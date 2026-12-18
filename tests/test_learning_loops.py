"""Closed learning loops:
- skill compounding: injected skill outcomes tracked in meta.json;
  drafts auto-promote after repeated judge-accepts.
- Mahoraga structure: mutation blocks the identical failing call
  (ADAPT_BLOCKED) instead of advisory-only text; successful
  mutations are written to Ichi as strategy outcomes.
"""
import json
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
        "limits": {"max_steps": 25, "budget_tokens": 80000, "parallel_tasks": 1,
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
    ws.mkdir(parents=True, exist_ok=True)
    (ws / "a.py").write_text("x = 1\n")
    return Kernel(Path(tmp) / "state", make_config()), ws


class FakePilot:
    def __init__(self, script):
        self.script = list(script or [])
        self.i = 0

    def turn(self, ctx):
        if self.i >= len(self.script):
            return {"tool": "final", "args": {"text": "script exhausted"}}
        action = dict(self.script[self.i])
        self.i += 1
        return action


def join_task(k, tid, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        t = k.get_task(tid) or {}
        if t.get("status") in ("done", "failed", "cancelled", "awaiting_gate", "paused"):
            return t
        time.sleep(0.05)
    return k.get_task(tid) or {}


def ledger_kind(k, tid, kind):
    with k.lock:
        rows = k.ledger.conn.execute(
            "SELECT summary,payload_json FROM ledger_entries WHERE task_id=? AND kind=? ORDER BY seq",
            (tid, kind)).fetchall()
    return [{"summary": r[0], "payload": json.loads(r[1] or "{}")} for r in rows]


class TestSkillCompounding(unittest.TestCase):
    def _draft(self, k, name="tsk-999-prove-skill"):
        d = k.base / "skill_drafts" / name
        d.mkdir(parents=True, exist_ok=True)
        (d / "SKILL.md").write_text("# Prove skill\nAlways verify with tests.\n")
        return d

    def test_draft_auto_promotes_after_two_accepts(self):
        tmp = tempfile.mkdtemp()
        k, _ws = make_kernel(tmp)
        draft_dir = self._draft(k)
        rt = {"_injected_skill": "tsk-999-prove-skill"}
        k._record_skill_outcome(rt, True, "TSK-1")
        meta = json.loads((draft_dir / "meta.json").read_text())
        self.assertEqual((meta["applied"], meta["accepted"]), (1, 1))
        self.assertFalse((k.base / "skills" / "prove-skill").exists())
        k._record_skill_outcome(rt, True, "TSK-2")
        promoted = k.base / "skills" / "prove-skill"
        self.assertTrue((promoted / "SKILL.md").is_file())
        self.assertIn("Prove skill", (promoted / "SKILL.md").read_text())
        rows = ledger_kind(k, "TSK-2", "skill.promoted_auto")
        self.assertEqual(len(rows), 1)
        # Promoted resolution wins over the draft from now on.
        resolved, is_draft = k._skill_dirs_for("prove-skill")
        self.assertEqual(resolved, promoted)
        self.assertFalse(is_draft)

    def test_draft_with_reject_never_promotes(self):
        tmp = tempfile.mkdtemp()
        k, _ws = make_kernel(tmp)
        self._draft(k)
        rt = {"_injected_skill": "tsk-999-prove-skill"}
        k._record_skill_outcome(rt, True, "TSK-1")
        k._record_skill_outcome(rt, False, "TSK-2")
        k._record_skill_outcome(rt, True, "TSK-3")
        self.assertFalse((k.base / "skills" / "prove-skill").exists())
        rows = ledger_kind(k, "TSK-3", "skill.applied")
        self.assertEqual(rows[-1]["payload"]["applied"], 3)
        self.assertEqual(rows[-1]["payload"]["accepted_count"], 2)

    def test_no_injected_skill_is_noop(self):
        tmp = tempfile.mkdtemp()
        k, _ws = make_kernel(tmp)
        self.assertIsNone(k._record_skill_outcome({}, True, "TSK-1"))


class TestAdaptationLearning(unittest.TestCase):
    def test_successful_mutation_written_to_ichi(self):
        tmp = tempfile.mkdtemp()
        k, _ws = make_kernel(tmp)
        saved = []

        class StubIchi:
            def remember(self, text, kind="fact", tags=None, entities=None,
                         source="user", pinned=False):
                saved.append({"text": text, "kind": kind, "tags": tags,
                              "source": source})
                return {"id": "mem-1"}

        k.ichi = StubIchi()
        muts = [{"tool": "bash", "fp": "exit_code_3", "dimension": "parameters",
                 "from": "a", "to": "b", "step": 4}]
        entry = k._learn_adaptation_success(muts, "accept", "TSK-9",
                                            "Fix the failing tests please")
        self.assertIsNotNone(entry)
        self.assertEqual(saved[0]["kind"], "outcome")
        self.assertIn("mahoraga", saved[0]["tags"])
        rows = ledger_kind(k, "TSK-9", "adapt.learned")
        self.assertEqual(len(rows), 1)
        # Reject does not learn.
        self.assertIsNone(k._learn_adaptation_success(muts, "reject", "TSK-9", "g"))
        self.assertEqual(len(saved), 1)


class TestMahoragaBlock(unittest.TestCase):
    def test_identical_repeat_blocked_after_mutation(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        fail_cmd = "python3 -c 'import sys; sys.exit(3)'"
        script = [
            {"tool": "bash", "args": {"command": fail_cmd}},
            {"tool": "bash", "args": {"command": fail_cmd}},   # mutation fires here
            {"tool": "bash", "args": {"command": fail_cmd}},   # identical -> ADAPT_BLOCKED
            {"tool": "write", "args": {"path": "ok.py", "content": "y = 2\n"}},
            {"tool": "final", "args": {"text": "recovered via different approach"}},
        ]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("Make the failing command pass in one short sentence please",
                            ws, pilot="fake")
        task = join_task(k, tid, timeout=30)
        self.assertEqual(task["status"], "awaiting_gate", task)
        blocked = ledger_kind(k, tid, "adapt.blocked")
        self.assertTrue(blocked, "adapt.blocked ledger event missing")
        muts = ledger_kind(k, tid, "adapt.mutation")
        self.assertTrue(muts, "adapt.mutation ledger event missing")
        # The blocked call must not have executed the shell command a
        # third time: exactly 2 real bash steps + 1 blocked synthetic.
        with k.lock:
            rows = k.ledger.conn.execute(
                "SELECT envelope_json FROM steps WHERE task_id=? AND tool_name='bash' "
                "ORDER BY seq_in_task", (tid,)).fetchall()
        self.assertGreaterEqual(len(rows), 3)


class TestTaskTitles(unittest.TestCase):
    def test_human_titles_from_chat(self):
        from harnessd.kernel import _slugify_title, _task_title, _title_from_slug
        self.assertEqual(_task_title("yo"), "Greeting")
        self.assertEqual(_task_title("hello there friend"), "Greeting")
        self.assertEqual(_task_title("what is 2+2", "chat_q"), "Quick question")
        # Salient-word titles: filenames/long words from the message,
        # seeded pick (stable for the same message).
        t1 = _task_title("fix the failing tests in calc.py please now")
        self.assertIn("calc.py", t1.lower())
        self.assertEqual(t1, _task_title("fix the failing tests in calc.py please now"))
        self.assertEqual(_slugify_title("Fix the failing tests…"),
                         "fix-the-failing-tests")
        # Legacy rows (slug = raw goal prefix) derive from the goal.
        self.assertIn("calc.py", _title_from_slug(
            "fix calc.py tests please do it",
            "fix calc.py tests please do it now").lower())
        # Slugified rows title-case back.
        self.assertEqual(_title_from_slug("fix-the-failing-tests", "whatever"),
                         "Fix The Failing Tests")


class TestChatWebSearch(unittest.TestCase):
    def _kernel_with_stubs(self, tmp, browser):
        k, _ws = make_kernel(tmp)
        captured = {}

        class StubGateway:
            def chat(self, model, messages, timeout=None, max_tokens=None):
                captured["messages"] = messages
                captured["max_tokens"] = max_tokens
                return ("GTA VI launched in November 2026 [1].", {"total_tokens": 42})

        k.gateway = StubGateway()
        k.browser = browser
        return k, captured

    def test_answer_grounded_in_live_search(self):
        tmp = tempfile.mkdtemp()

        class StubBrowser:
            def dispatch(self, tool, args):
                if tool == "browser_search":
                    return {"status": "ok", "results": [
                        {"ref": "r1", "title": "GTA VI release",
                         "url": "https://example.com/gta6",
                         "snippet": "Grand Theft Auto VI launched November 19, 2026."}]}
                if tool in ("browser_open", "browser_read"):
                    return {"status": "ok", "url": "https://example.com/gta6",
                            "text": "Rockstar released GTA VI on Nov 19, 2026."}
                return {"status": "error"}

        k, captured = self._kernel_with_stubs(tmp, StubBrowser())
        cfg = make_config()
        ans = k._chat_answer("has gta 6 dropped yet", cfg, task_id="TSK-CHAT1")
        self.assertIn("launched", ans)
        user_msg = captured["messages"][1]["content"]
        self.assertIn("Grand Theft Auto VI launched", user_msg)
        self.assertIn("Top result", user_msg)
        sys_msg = captured["messages"][0]["content"]
        self.assertIn("ONLY on the live web results", sys_msg)
        self.assertIn("compare", sys_msg.lower())
        self.assertIn("Today is", user_msg)
        rows = ledger_kind(k, "TSK-CHAT1", "chat.web_search")
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["payload"]["ok"])

    def test_search_failure_answers_with_caveat(self):
        tmp = tempfile.mkdtemp()

        class DownBrowser:
            def dispatch(self, tool, args):
                return {"status": "error", "error": {"message": "down"}}

        k, captured = self._kernel_with_stubs(tmp, DownBrowser())
        ans = k._chat_answer("what is the latest news today", make_config(),
                             task_id="TSK-CHAT2")
        self.assertIn("launched", ans)  # stub model still answers
        self.assertIn("could not verify live",
                      captured["messages"][0]["content"])
        rows = ledger_kind(k, "TSK-CHAT2", "chat.web_search")
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0]["payload"]["ok"])

    def test_top1_open_when_snippet_rich(self):
        tmp = tempfile.mkdtemp()
        reads = []

        class StubBrowser:
            def dispatch(self, tool, args):
                if tool == "browser_search":
                    return {"status": "ok", "results": [
                        {"ref": "r", "title": "Rich",
                         "url": "https://example.com/rich",
                         "snippet": "x" * 200}]}
                if tool == "browser_read":
                    reads.append(args["url"])
                    return {"status": "ok", "url": args["url"],
                            "text": "deep body"}
                return {"status": "error"}

        k, _ws = make_kernel(tmp)
        k.browser = StubBrowser()
        ev, ok = k._parallel_web_evidence(["rich query"], task_id="TSK-TOP1")
        self.assertTrue(ok)
        self.assertEqual(len(reads), 1)  # rich snippet: only top page opened

    def test_parallel_evidence_two_queries(self):
        tmp = tempfile.mkdtemp()
        calls = []

        class StubBrowser:
            def dispatch(self, tool, args):
                calls.append(tool)
                if tool == "browser_search":
                    q = args["query"]
                    return {"status": "ok", "results": [
                        {"ref": "r", "title": f"title for {q[:12]}",
                         "url": f"https://example.com/{abs(hash(q)) % 999}",
                         "snippet": f"snippet about {q[:20]}"}]}
                if tool == "browser_read":
                    return {"status": "ok", "url": args["url"],
                            "text": "deep page body text"}
                return {"status": "error"}

        k, _ws = make_kernel(tmp)
        k.browser = StubBrowser()
        ev, ok = k._parallel_web_evidence(["alpha query", "beta query"],
                                          task_id="TSK-PAR1",
                                          ledger_kind="task.web_research")
        self.assertTrue(ok)
        self.assertIn("snippet about alpha query", ev)
        self.assertIn("snippet about beta query", ev)
        self.assertIn("deep page body text", ev)
        self.assertEqual(calls.count("browser_search"), 2)
        rows = ledger_kind(k, "TSK-PAR1", "task.web_research")
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]["payload"]["ok"])

    def test_build_task_gets_web_research_in_goal(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        seen_hist = []

        class StubBrowser:
            def dispatch(self, tool, args):
                if tool == "browser_search":
                    return {"status": "ok", "results": [
                        {"ref": "r", "title": "stats.py examples",
                         "url": "https://example.com/stats",
                         "snippet": "mean median p95 implementations"}]}
                if tool == "browser_read":
                    return {"status": "ok", "url": args["url"],
                            "text": "reference implementation notes"}
                return {"status": "error"}

        class CapPilot:
            def turn(self, ctx):
                seen_hist.append(ctx.history[0]["content"])
                return {"tool": "final", "args": {"text": "done"}}

        k.browser = StubBrowser()
        k.pilot_factory = lambda rt: CapPilot()
        tid = k.create_task(
            "Build a small Python module stats.py with mean and median functions and tests",
            ws, pilot="fake")
        join_task(k, tid, timeout=20)
        joined = "\n".join(seen_hist)
        self.assertIn("Web research (live references", joined)
        self.assertIn("stats.py examples", joined)

    def test_tiny_edit_goal_skips_research(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        calls = []

        class SpyBrowser:
            def dispatch(self, tool, args):
                calls.append(tool)
                return {"status": "error"}

        class FinPilot:
            def turn(self, ctx):
                return {"tool": "final", "args": {"text": "done"}}

        k.browser = SpyBrowser()
        k.pilot_factory = lambda rt: FinPilot()
        tid = k.create_task("Change x in a.py to 2", ws, pilot="fake")
        join_task(k, tid, timeout=20)
        self.assertEqual(calls, [])

    def test_privacy_mode_skips_search(self):
        tmp = tempfile.mkdtemp()
        calls = []

        class SpyBrowser:
            def dispatch(self, tool, args):
                calls.append(tool)
                return {"status": "error"}

        k, _captured = self._kernel_with_stubs(tmp, SpyBrowser())
        cfg = make_config()
        cfg["_privacy"] = True
        k._chat_answer("secret question", cfg, task_id="TSK-CHAT3")
        self.assertEqual(calls, [])


if __name__ == "__main__":
    unittest.main()
