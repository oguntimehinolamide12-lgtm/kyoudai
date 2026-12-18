"""Teams tranche: meeting cross-exam, kazoku merge/handoffs, dex, jobs, pr-prep/spec/coverage."""
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.kernel import Kernel  # noqa: E402


def make_config():
    return {
        "models": {"primary": "tagflow-code-flash-1", "fallback": ["tagflow-chat-27b"],
                   "base_url": "http://127.0.0.1:20129/v1", "timeouts_s": {}},
        "limits": {"max_steps": 10, "budget_tokens": 80000, "parallel_tasks": 1,
                   "step_timeout_s": 30, "tool_timeout_s": 10},
        "sandbox": {"tier": 1, "network": "none"},
        "judge": {"enabled": True, "model": "tagflow-chat-27b", "max_reject_rounds": 1},
        "supervisor": {"enabled": True, "soft_cap_ratio": 0.6},
        "tiers": {"grant_tier": 1},
        "privacy": {"enabled": False, "allowed_models": ["tagflow-chat-27b"]},
        "doctor": {"browser_url": "http://127.0.0.1:7613"},
        "meeting": {"cross_exam": True},
    }


def make_kernel(tmp):
    ws = Path(tmp) / "ws"
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / "src" / "a.py").write_text("x = 1\n")
    (ws / "src" / "b.py").write_text("y = 2\n")
    return Kernel(Path(tmp) / "state", make_config()), ws


class FakePilot:
    def __init__(self, script):
        self.script = list(script or [])
        self.i = 0

    def turn(self, ctx):
        if self.i >= len(self.script):
            return {"tool": "final", "args": {"text": "__SCRIPT_EXHAUSTED__"}}
        a = self.script[self.i]
        self.i += 1
        return a


def wait_for(fn, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        v = fn()
        if v:
            return v
        time.sleep(0.1)
    return fn()


class TestMeetingKazokuDex(unittest.TestCase):
    def test_meeting_fake_cross_exam(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        rec = k.meeting("Improve src/a.py with a small safe change", ws, pilot="fake")
        done = wait_for(lambda: rec.get("status") == "done" and rec.get("critiques"))
        self.assertTrue(done, rec)
        self.assertEqual(len(rec["critiques"]), 3)
        self.assertEqual(len(rec["revised_pitches"]), 3)
        self.assertIn("Revised", rec["plan"])
        self.assertTrue(rec["task_id"])

    def test_meeting_chat_greeting(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        rec = k.meeting("hi", ws, pilot="fake")
        self.assertEqual(rec["status"], "done")
        self.assertTrue((rec["plan"] or "").startswith("Hi!"))

    def test_kazoku_merge_disjoint(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        def script(path, content):
            return lambda rt: FakePilot([
                {"tool": "write", "args": {"path": path, "content": content}},
                {"tool": "final", "args": {"text": "done"}}])
        k.pilot_factory = script("src/a.py", "x = 10\n")
        t1 = k.create_task("Write src/a.py in one short sentence please", ws, pilot="fake", lane="KZ-T")
        k.tasks[t1]["thread"].join(10)
        k.pilot_factory = script("src/b.py", "y = 20\n")
        t2 = k.create_task("Write src/b.py in one short sentence please", ws, pilot="fake", lane="KZ-T")
        k.tasks[t2]["thread"].join(10)
        k.kazokus["KZ-T"] = {"id": "KZ-T", "lanes": [
            {"title": "lane-a", "task_id": t1}, {"title": "lane-b", "task_id": t2}]}
        res = k.kazoku_merge("KZ-T")
        self.assertEqual(res["conflicts"], [])
        self.assertEqual((ws / "src" / "a.py").read_text(), "x = 10\n")
        self.assertEqual((ws / "src" / "b.py").read_text(), "y = 20\n")

    def test_kazoku_sequential_handoff(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        rec = k.kazoku([{"title": "first", "goal": "Read src/a.py in one short sentence please"},
                        {"title": "second", "goal": "Read src/b.py in one short sentence please"}],
                       ws, pilot="fake", sequential=True)

        def _done():
            lanes = rec.get("lanes") or []
            if len(lanes) < 2:
                return None
            st = k.kazoku_status(rec["id"])
            return st if st.get("all_terminal") else None

        st = wait_for(_done)
        self.assertIsNotNone(st, rec)
        self.assertIn("Previous lane (first) outcome:", st["lanes"][1]["goal"])

    def test_dex_run_fake(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        k.pilot_factory = lambda rt: FakePilot([{"tool": "final", "args": {"text": "dex done"}}])
        k.register_dex("demo", ws, "Read src/a.py in one short sentence please", pilot="fake")
        res = k.run_dex("demo")
        self.assertTrue(res["ok"])
        k.tasks[res["task_id"]]["thread"].join(10)
        self.assertEqual(k.get_task(res["task_id"])["status"], "awaiting_gate")


class TestJobsPrepSpec(unittest.TestCase):
    def test_interval_job_fires(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        k.register_job("j1", "Read src/a.py in one short sentence please", ws, 5, pilot="fake")
        k.jobs["j1"]["next_due_ms"] = 0
        k._run_due_jobs()
        self.assertIsNotNone(k.jobs["j1"]["last_task_id"])
        self.assertTrue(any("j1" in n["message"] for n in k.notifications()))

    def test_pr_prep_and_spec(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        script = [{"tool": "write", "args": {"path": "src/a.py", "content": "x = 2\n"}},
                  {"tool": "final", "args": {"text": "changed a"}}]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("Change src/a.py in one short sentence please", ws, pilot="fake")
        k.tasks[tid]["thread"].join(10)
        prep = k.pr_prep(tid)
        self.assertIn("risk=", prep["markdown"])
        spec = k.spec_from_issue("Session refresh bug\n- Refresh only when expired\n")
        self.assertIn("Refresh only when expired", spec["markdown"])

    def test_coverage_shape(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        script = [{"tool": "write", "args": {"path": "src/a.py", "content": "x = 2\n"}},
                  {"tool": "write", "args": {"path": "tests/test_a.py",
                                             "content": "def test_x():\n    assert True\n"}},
                  {"tool": "final", "args": {"text": "done"}}]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("Change src/a.py in one short sentence please", ws, pilot="fake")
        k.tasks[tid]["thread"].join(10)
        rep = k.coverage_report(tid)
        self.assertGreaterEqual(rep["matched"], 1)


if __name__ == "__main__":
    unittest.main()
