"""V2 core: ledger chain, CAS, intent routing, kernel loop, judge honesty, backup."""
import json
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.cas import Cas  # noqa: E402
from harnessd.intent import classify, eval_arithmetic  # noqa: E402
from harnessd.kernel import Kernel  # noqa: E402
from harnessd.ledger import Ledger  # noqa: E402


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
    }


def make_kernel(tmp):
    ws = Path(tmp) / "ws"
    (ws / "src").mkdir(parents=True, exist_ok=True)
    (ws / "src" / "a.py").write_text("x = 1\n")
    return Kernel(Path(tmp) / "state", make_config()), ws


class FakePilot:
    def __init__(self, script, usage=None):
        self.script = list(script or [])
        self.i = 0
        self.usage = usage

    def turn(self, ctx):
        if self.i >= len(self.script):
            return {"tool": "final", "args": {"text": "__SCRIPT_EXHAUSTED__"}}
        action = dict(self.script[self.i])
        self.i += 1
        if self.usage:
            action["_usage"] = self.usage
        return action


class TestLedgerCas(unittest.TestCase):
    def test_chain_and_tamper(self):
        lg = Ledger(Path(tempfile.mkdtemp()) / "t.db")
        lg.append("a.b", "kernel", "one", {"x": 1}, task_id="T1")
        lg.append("a.c", "kernel", "two", {}, task_id="T1")
        ok, checked, broken, _h = lg.verify()
        self.assertTrue(ok)
        self.assertEqual(checked, 2)
        with lg.lock:
            lg.conn.execute("UPDATE ledger_entries SET summary='evil' WHERE seq=1")
        ok2, _c, broken2, _h2 = lg.verify()
        self.assertFalse(ok2)
        self.assertEqual(broken2, 1)
        lg.close()

    def test_cas_roundtrip(self):
        cas = Cas(Path(tempfile.mkdtemp()) / "cas")
        h = cas.put(b"hello")
        self.assertEqual(cas.get(h), b"hello")
        self.assertTrue(cas.exists(h))


class TestIntent(unittest.TestCase):
    def test_classify_table(self):
        self.assertEqual(classify("hi")[0], "chat")
        self.assertEqual(classify("hello there")[0], "chat")
        self.assertEqual(classify("2 multiplied by 2 is what")[0], "chat_q")
        self.assertEqual(classify("what is the capital of France?")[0], "chat_q")
        self.assertEqual(classify("fix it")[0], "ambiguous")
        self.assertEqual(classify("fix src/a.py please now")[0], "task")
        # Factual questions route to the grounded chat path, not the
        # tool loop (regression: "has gta 6 dropped yet" answered
        # stale from the task path despite searching).
        self.assertEqual(classify("has gta 6 dropped yet")[0], "chat_q")
        self.assertEqual(classify("has gta 6 dropped yet?")[0], "chat_q")
        self.assertEqual(classify("did the update ship yesterday")[0], "chat_q")
        self.assertEqual(classify("can you fix calc.py?")[0], "task")

    def test_arithmetic(self):
        self.assertEqual(eval_arithmetic("2 multiplied by 2 is what"), "2 × 2 = 4")
        self.assertEqual(eval_arithmetic("what is 123 + 456?"), "123 + 456 = 579")
        self.assertIsNone(eval_arithmetic("fix the bug"))


class TestKernelPaths(unittest.TestCase):
    def test_greeting_instant_no_gateway(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)

        class Boom:
            def chat(self, model, messages):
                raise AssertionError("gateway must not be called for greetings")

        k.gateway = Boom()
        tid = k.create_task("hi", ws, pilot="tagflow")
        k.tasks[tid]["thread"].join(10)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "done")
        self.assertTrue((task["outcome"] or "").startswith("Hi!"))

    def test_arithmetic_task_answers_done(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        tid = k.create_task("2 multiplied by 2 is what", ws, pilot="tagflow")
        k.tasks[tid]["thread"].join(10)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "done")
        self.assertIn("= 4", task["outcome"] or "")

    def test_ambiguous_then_clarify_runs(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        k.pilot_factory = lambda rt: FakePilot(rt.get("fake_script") or [
            {"tool": "final", "args": {"text": "clarified and done"}}])
        tid = k.create_task("fix it", ws, pilot="fake")
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_clarification")
        res = k.clarify(tid, "the x value in src/a.py")
        self.assertTrue(res["ok"])
        k.tasks[tid]["thread"].join(10)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_gate")
        self.assertIn("Clarification: the x value", task["goal"])

    def test_task_loop_shadow_diff_apply(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        script = [{"tool": "write", "args": {"path": "src/a.py", "content": "x = 2\n"}},
                  {"tool": "final", "args": {"text": "changed x"}}]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("Change x in src/a.py in one short sentence please", ws, pilot="fake")
        k.tasks[tid]["thread"].join(10)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_gate")
        self.assertEqual((ws / "src" / "a.py").read_text(), "x = 1\n")  # untouched until apply
        d = k.diffs(tid)
        self.assertEqual(len(d["files"]), 1)
        self.assertIn("risk_level", d["files"][0])
        res = k.apply_diffs(tid)
        self.assertEqual(res["applied"], ["src/a.py"])
        self.assertEqual((ws / "src" / "a.py").read_text(), "x = 2\n")

    def test_fake_judge_is_skipped_never_accept(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        script = [{"tool": "final", "args": {"text": "done"}}]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("Read src/a.py in one short sentence please", ws, pilot="fake")
        k.tasks[tid]["thread"].join(10)
        task = k.get_task(tid)
        judge = [s for s in task["steps"] if s["kind"] == "judge"]
        self.assertTrue(judge)
        self.assertEqual(judge[0]["status"], "skipped")
        self.assertEqual(task["status"], "awaiting_gate")

    def test_budget_hard_stop(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        script = [{"tool": "read", "args": {"path": "src/a.py"}},
                  {"tool": "final", "args": {"text": "done"}}]
        k.pilot_factory = lambda rt: FakePilot(script, usage={"total_tokens": 99999})
        tid = k.create_task("Read src/a.py in one short sentence please", ws,
                            pilot="fake", budget_tokens=100)
        k.tasks[tid]["thread"].join(10)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "paused")
        self.assertIn("budget", task["outcome"] or "")

    def test_backup_roundtrip(self):
        tmp = tempfile.mkdtemp()
        k, _ws = make_kernel(tmp)
        tid = k.create_task("hi", _ws, pilot="tagflow")
        k.tasks[tid]["thread"].join(10)
        b = k.backup()
        v = k.verify_backup(b["dir"])
        self.assertTrue(v["ok"], v)


class TestDoctorNoFabrication(unittest.TestCase):
    def test_provider_rows_unmeasured(self):
        from harnessd.gateway import TagflowGateway
        gw = TagflowGateway()
        gw.list_models = lambda: ["tagflow-code-flash-1", "tagflow-chat-27b"]  # noqa: SLF001
        snap = gw.doctor()
        for r in snap["providers"]:
            if r["model"].startswith("tagflow"):
                self.assertIsNone(r["trust_score"])
                self.assertIsNone(r["p95_ms"])
                self.assertEqual(r["n"], 0)


if __name__ == "__main__":
    unittest.main()
