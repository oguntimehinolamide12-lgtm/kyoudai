"""Kernel/tools hardening regressions: clarify shadow gate, sandbox-only
coverage/format, symlink refusal + deletions, atomic/corrupt sidecars, loud
import failures, bash nonzero errors, apply atomicity/status guard, token
accounting, judge evidence/latency, cancel-before-dispatch."""
import contextlib
import hashlib
import io
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.cas import Cas  # noqa: E402
from harnessd.kernel import Kernel  # noqa: E402
from harnessd.tools import Dispatcher  # noqa: E402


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
    (ws / "src" / "b.py").write_text("y = 2\n")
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


TERMINAL = ("done", "failed", "cancelled", "awaiting_gate", "paused")


def join_task(k, tid, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        t = k.get_task(tid) or {}
        if t.get("status") in TERMINAL:
            return t
        time.sleep(0.05)
    return k.get_task(tid) or {}


def ledger_entries(k, tid, kind):
    return [e for e in k.ledger.entries(task_id=tid) if e["kind"] == kind]


class TestClarifyShadow(unittest.TestCase):
    def test_ambiguous_gets_shadow_copy_and_gate(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        script = [{"tool": "write", "args": {"path": "src/a.py", "content": "x = 99\n"}},
                  {"tool": "final", "args": {"text": "changed"}}]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("fix it", ws, pilot="fake")
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_clarification")
        self.assertNotEqual(task["shadow_dir"], task["workspace_dir"])
        shadow = Path(task["shadow_dir"])
        self.assertEqual((shadow / "src" / "a.py").read_text(), "x = 1\n")
        res = k.clarify(tid, "the x value in src/a.py")
        self.assertTrue(res["ok"], res)
        task = join_task(k, tid)
        self.assertEqual(task["status"], "awaiting_gate")
        self.assertEqual((ws / "src" / "a.py").read_text(), "x = 1\n")  # gated, not in-place
        d = k.diffs(tid)
        self.assertEqual([f["path"] for f in d["files"]], ["src/a.py"])
        res = k.apply_diffs(tid)
        self.assertEqual(res["applied"], ["src/a.py"])
        self.assertEqual((ws / "src" / "a.py").read_text(), "x = 99\n")

    def test_legacy_inplace_clarify_row_gets_shadow(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        script = [{"tool": "write", "args": {"path": "src/a.py", "content": "x = 7\n"}},
                  {"tool": "final", "args": {"text": "changed"}}]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("fix it", ws, pilot="fake")
        # Simulate a pre-fix row whose shadow_dir points at the real workspace.
        with k.lock:
            k.ledger.conn.execute(
                "UPDATE tasks SET shadow_dir=? WHERE task_id=?", (str(ws), tid))
        k.tasks[tid]["shadow"] = ws
        res = k.clarify(tid, "the x value in src/a.py")
        self.assertTrue(res["ok"], res)
        task = k.get_task(tid)
        self.assertNotEqual(task["shadow_dir"], task["workspace_dir"])
        join_task(k, tid)
        self.assertEqual((ws / "src" / "a.py").read_text(), "x = 1\n")


class TestCoverageSandboxOnly(unittest.TestCase):
    def test_coverage_report_never_host_run(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        script = [{"tool": "write", "args": {"path": "src/a.py", "content": "x = 2\n"}},
                  {"tool": "write", "args": {"path": "tests/test_a.py",
                                             "content": "def test_x():\n    assert True\n"}},
                  {"tool": "final", "args": {"text": "done"}}]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("Change src/a.py in one short sentence please", ws, pilot="fake")
        join_task(k, tid)
        rep = k.coverage_report(tid)
        self.assertGreaterEqual(rep["matched"], 1)
        self.assertNotIn("host_run", rep.get("run") or {})
        self.assertNotIn("host_run", json.dumps(rep))
        src = (Path(__file__).resolve().parent.parent / "harnessd" / "kernel.py").read_text(
            encoding="utf-8")
        self.assertNotIn('"host_run"', src)


class TestSymlinksAndDeletions(unittest.TestCase):
    def test_shadow_copy_recreates_symlinks_not_content(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        outside = Path(tmp) / "outside.txt"
        outside.write_text("secret\n")
        (ws / "link.txt").symlink_to(outside)
        ext_dir = Path(tmp) / "extdir"
        ext_dir.mkdir()
        (ext_dir / "f.txt").write_text("ext\n")
        (ws / "linkdir").symlink_to(ext_dir, target_is_directory=True)
        k.pilot_factory = lambda rt: FakePilot([{"tool": "final", "args": {"text": "done"}}])
        tid = k.create_task("Read src/a.py in one short sentence please", ws, pilot="fake")
        join_task(k, tid)
        shadow = Path(k.get_task(tid)["shadow_dir"])
        self.assertTrue((shadow / "link.txt").is_symlink())
        self.assertEqual((shadow / "link.txt").resolve(), outside.resolve())
        self.assertTrue((shadow / "linkdir").is_symlink())
        paths = [f["path"] for f in k.diffs(tid)["files"]]
        self.assertNotIn("link.txt", paths)
        self.assertNotIn("linkdir/f.txt", paths)
        # Dispatcher writes through a symlink are refused.
        disp = Dispatcher(shadow, k.cas, tier=1)
        r = disp.dispatch("write", {"path": "link.txt", "content": "pwned\n"})
        self.assertNotEqual(r["status"], "ok")
        r2 = disp.dispatch("write", {"path": "linkdir/new.txt", "content": "pwned\n"})
        self.assertNotEqual(r2["status"], "ok")
        self.assertEqual(outside.read_text(), "secret\n")
        self.assertFalse((ext_dir / "new.txt").exists())

    def test_apply_refuses_symlink_destination(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        outside = Path(tmp) / "outside.txt"
        outside.write_text("secret\n")
        script = [{"tool": "write", "args": {"path": "src/a.py", "content": "x = 5\n"}},
                  {"tool": "final", "args": {"text": "changed"}}]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("Change src/a.py in one short sentence please", ws, pilot="fake")
        join_task(k, tid)
        self.assertEqual(k.get_task(tid)["status"], "awaiting_gate")
        # Swap the destination for a symlink after the gate: nothing may
        # be written through it (diffs omits it, apply must not touch it).
        (ws / "src" / "a.py").unlink()
        (ws / "src" / "a.py").symlink_to(outside)
        res = k.apply_diffs(tid)
        self.assertNotIn("src/a.py", res.get("applied") or [])
        self.assertEqual(outside.read_text(), "secret\n")

    def test_deletion_diff_and_apply(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        script = [{"tool": "write", "args": {"path": "src/a.py", "content": "x = 3\n"}},
                  {"tool": "bash", "args": {"command": "rm src/b.py"}},
                  {"tool": "final", "args": {"text": "done"}}]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("Change src/a.py and remove src/b.py please now",
                            ws, pilot="fake")
        join_task(k, tid)
        d = {f["path"]: f for f in k.diffs(tid)["files"]}
        self.assertIn("src/b.py", d)
        self.assertTrue(d["src/b.py"]["deleted"])
        self.assertEqual(d["src/b.py"]["patch"], "")
        self.assertEqual(d["src/b.py"]["base_sha256"],
                         hashlib.sha256(b"y = 2\n").hexdigest())
        res = k.apply_diffs(tid)
        self.assertIn("src/b.py", res["applied"])
        self.assertFalse((ws / "src" / "b.py").exists())
        self.assertEqual((ws / "src" / "a.py").read_text(), "x = 3\n")


class TestSidecars(unittest.TestCase):
    def test_atomic_save_and_corrupt_sidecar_quarantined(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        k.register_dex("demo", ws, "Read src/a.py please now ok", pilot="fake")
        data = json.loads((k.base / "dex.json").read_text(encoding="utf-8"))
        self.assertIn("demo", data)
        self.assertEqual(list(k.base.glob(".*.tmp")), [])
        # Corrupt both sidecars, then boot a fresh kernel over the same state.
        (k.base / "dex.json").write_text("{not json", encoding="utf-8")
        (k.base / "jobs.json").write_text("[1,2", encoding="utf-8")
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            k2 = Kernel(k.base, make_config())
        self.assertEqual(k2.dex, {})
        self.assertEqual(k2.jobs, {})
        self.assertIn("corrupt dex.json", err.getvalue())
        self.assertIn("corrupt jobs.json", err.getvalue())
        self.assertEqual(list(k.base.glob("dex.json.corrupt-*"))[0].read_text(), "{not json")
        self.assertTrue(list(k.base.glob("jobs.json.corrupt-*")))

    def test_failed_subsystem_import_warns_loudly(self):
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        sentinel = object()
        prev = sys.modules.get("harnessd.forge", sentinel)
        sys.modules["harnessd.forge"] = None  # `from .forge import ...` now fails
        err = io.StringIO()
        try:
            with contextlib.redirect_stderr(err):
                k = Kernel(Path(tmp) / "state", make_config())
        finally:
            if prev is sentinel:
                sys.modules.pop("harnessd.forge", None)
            else:
                sys.modules["harnessd.forge"] = prev
        self.assertIsNone(k.forge)
        self.assertIn("forge", err.getvalue())
        self.assertIn("WARNING", err.getvalue())


class TestBashAndFormat(unittest.TestCase):
    def _disp(self, tmp):
        root = Path(tmp) / "shadow"
        (root / "src").mkdir(parents=True, exist_ok=True)
        return Dispatcher(root, Cas(Path(tmp) / "cas"), tier=1), root

    def test_route_ordering_by_ewma(self):
        tmp = tempfile.mkdtemp()
        k = Kernel(Path(tmp) / "state", make_config())
        k._route_stats = {
            "slow-ok": {"ewma_ms": 45000, "attempts": 10, "failures": 0, "parse_ok": 10},
            "fast-ok": {"ewma_ms": 2000, "attempts": 10, "failures": 1, "parse_ok": 9},
            "dead": {"ewma_ms": 3000, "attempts": 10, "failures": 9, "parse_ok": 1},
        }
        ordered = k._order_fallbacks(["slow-ok", "unknown-1", "dead", "fast-ok"])
        self.assertEqual(ordered[0], "fast-ok")       # known-fast first
        self.assertEqual(ordered[1], "unknown-1")     # unknown next
        self.assertEqual(ordered[-1], "slow-ok")      # known-slow last (dead penalised by failures)

    def test_edit_failure_injects_exact_content_then_recovers(self):
        # Model guesses wrong old text, harness injects exact file
        # content, scripted correct edit then succeeds (loop avoided).
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        original = "class Vec2:\n    def __init__(self, x, y):\n        self.x, self.y = x, y\n"
        (ws / "v.py").write_text(original)
        k = Kernel(Path(tmp) / "state", make_config())

        class SrcPilot:
            def __init__(self):
                self.script = [
                    {"tool": "edit", "args": {"path": "v.py", "old": "class Vec2:  # wrong guess",
                                             "new": "class Vec2:\n    pass  # wrong"}},
                    {"tool": "edit", "args": {"path": "v.py",
                                             "old": "class Vec2:\n    def __init__(self, x, y):",
                                             "new": "class Vec2:\n    def __eq__(self, other):\n        return isinstance(other, Vec2) and (self.x, self.y) == (other.x, other.y)\n\n    def __init__(self, x, y):"}},
                    {"tool": "final", "args": {"text": "fixed"}},
                ]
                self.i = 0

            def turn(self, ctx):
                a = self.script[min(self.i, len(self.script) - 1)]
                self.i += 1
                return a

        k.pilot_factory = lambda rt: SrcPilot()
        tid = k.create_task("Add __eq__ to Vec2 in v.py in one short sentence please", ws, pilot="fake")
        k.tasks[tid]["thread"].join(15)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_gate", task)
        edits = [s for s in task["steps"] if s["tool_name"] == "edit"]
        self.assertEqual([s["status"] for s in edits], ["error", "ok"])

    def test_ichi_memory_recalled_into_task_context(self):
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        (ws / "a.txt").write_text("x\n")
        k = Kernel(Path(tmp) / "state", make_config())
        k.ichi.remember("Vec2 equality needs __eq__ comparing x and y",
                        kind="fact", tags=["vec2"])
        seen = {}

        class CapPilot:
            def turn(self, ctx):
                seen["history"] = list(ctx.history)
                return {"tool": "final", "args": {"text": "done"}}

        k.pilot_factory = lambda rt: CapPilot()
        tid = k.create_task("Use Vec2 equality in a short sentence please", ws, pilot="fake")
        k.tasks[tid]["thread"].join(15)
        first = seen["history"][0]["content"]
        self.assertIn("Related memory (Ichi)", first)
        self.assertIn("__eq__", first)

    def test_miner_auto_drafts_and_dedupes(self):
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        (ws / "a.txt").write_text("x\n")
        k = Kernel(Path(tmp) / "state", make_config())

        class TwoWritePilot:
            def turn(self, ctx):
                # stateless-ish: decide by history length
                n = len(ctx.history)
                if n <= 1:
                    return {"tool": "write", "args": {"path": "b.txt", "content": "b"}}
                if n <= 3:
                    return {"tool": "write", "args": {"path": "c.txt", "content": "c"}}
                return {"tool": "final", "args": {"text": "made b and c"}}

        k.pilot_factory = lambda rt: TwoWritePilot()
        tid = k.create_task("Create files b.txt and c.txt in one short sentence please",
                            ws, pilot="fake")
        k.tasks[tid]["thread"].join(15)
        self.assertEqual(k.get_task(tid)["status"], "awaiting_gate")
        drafts = list((Path(tmp) / "state" / "skill_drafts").glob("*/SKILL.md"))
        self.assertTrue(drafts, "miner did not auto-draft from qualified finish")
        again = k.mine_skills(limit=10)
        self.assertEqual(again["count"], 0)  # deduped

    def test_mahoraga_mutation_on_repeated_failure(self):
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        (ws / "v.py").write_text("class Vec2:\n    pass\n")
        k = Kernel(Path(tmp) / "state", make_config())

        class FlakyPilot:
            def __init__(self):
                self.script = [
                    {"tool": "edit", "args": {"path": "v.py", "old": "class Vec2:  # guess1", "new": "x"}},
                    {"tool": "edit", "args": {"path": "v.py", "old": "class Vec2:  # guess1", "new": "x"}},
                    {"tool": "edit", "args": {"path": "v.py", "old": "class Vec2:\n    pass",
                                             "new": "class Vec2:\n    def __eq__(self, o):\n        return isinstance(o, Vec2) and self.__dict__ == o.__dict__\n    pass"}},
                    {"tool": "final", "args": {"text": "fixed"}},
                ]
                self.i = 0

            def turn(self, ctx):
                a = self.script[min(self.i, len(self.script) - 1)]
                self.i += 1
                return a

        k.pilot_factory = lambda rt: FlakyPilot()
        tid = k.create_task("Add equality to Vec2 in v.py in one short sentence please",
                            ws, pilot="fake")
        k.tasks[tid]["thread"].join(15)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_gate", task)
        with k.lock:
            kinds = [r[0] for r in k.ledger.conn.execute(
                "SELECT kind FROM ledger_entries WHERE task_id=? ORDER BY seq", (tid,))]
        self.assertIn("adapt.plan_committed", kinds)
        self.assertIn("adapt.mutation", kinds)
        self.assertIn("adapt.attempt", kinds)

    def test_edit_syntax_guard_rolls_back(self):
        tmp = tempfile.mkdtemp()
        root = Path(tmp) / "ws"
        (root / "m.py").parent.mkdir(parents=True, exist_ok=True)
        (root / "m.py").write_text("class A:\n    pass\n")
        from harnessd.cas import Cas as _Cas
        from harnessd.tools import Dispatcher as _Disp
        disp = _Disp(root, _Cas(Path(tmp) / "cas"), tier=1)
        r = disp.dispatch("edit", {"path": "m.py", "old": "class A:\n    pass",
                                   "new": "class A:\npass\n  def x(self):\n        return 1"})
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["error"]["code"], "SYNTAX_ERROR")
        self.assertEqual((root / "m.py").read_text(), "class A:\n    pass\n")

    def test_edit_lines_replaces_range_and_bounds(self):
        tmp = tempfile.mkdtemp()
        root = Path(tmp) / "ws"
        root.mkdir(parents=True)
        (root / "m.py").write_text("a = 1\nb = 2\nc = 3\n")
        from harnessd.cas import Cas as _Cas
        from harnessd.tools import Dispatcher as _Disp
        disp = _Disp(root, _Cas(Path(tmp) / "cas"), tier=1)
        r = disp.dispatch("edit_lines", {"path": "m.py", "start_line": 2, "end_line": 2,
                                         "content": "b = 20\nbb = 21\n"})
        self.assertEqual(r["status"], "ok", r)
        self.assertEqual((root / "m.py").read_text(), "a = 1\nb = 20\nbb = 21\nc = 3\n")
        bad = disp.dispatch("edit_lines", {"path": "m.py", "start_line": 9, "end_line": 9,
                                           "content": "x = 1\n"})
        self.assertEqual(bad["status"], "error")
        syn = disp.dispatch("edit_lines", {"path": "m.py", "start_line": 1, "end_line": 1,
                                           "content": "def broken(:\n"})
        self.assertEqual(syn["error"]["code"], "SYNTAX_ERROR")
        self.assertIn("b = 20", (root / "m.py").read_text())
        rd = disp.dispatch("read", {"path": "m.py"})
        self.assertIn("2|b = 20", rd["numbered_content"])

    def test_repeated_reads_do_not_loop_kill(self):
        # Bench TSK-1090: model re-read the same file 3x while fixing
        # tests and loop-detection killed the task. Reads are exempt.
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        (ws / "a.py").write_text("x = 1\n")
        k = Kernel(Path(tmp) / "state", make_config())

        class ReadThricePilot:
            def __init__(self):
                self.script = [
                    {"tool": "read", "args": {"path": "a.py"}},
                    {"tool": "read", "args": {"path": "a.py"}},
                    {"tool": "read", "args": {"path": "a.py"}},
                    {"tool": "final", "args": {"text": "read thrice"}},
                ]
                self.i = 0

            def turn(self, ctx):
                a = self.script[min(self.i, len(self.script) - 1)]
                self.i += 1
                return a

        k.pilot_factory = lambda rt: ReadThricePilot()
        tid = k.create_task("Read a.py three times in one short sentence please", ws, pilot="fake")
        k.tasks[tid]["thread"].join(15)
        self.assertEqual(k.get_task(tid)["status"], "awaiting_gate")

    def test_mutation_resets_identical_call_counter(self):
        # Wrong edit x3 would loop-kill, but Mahoraga mutation after the
        # 2nd failure resets the counter; 3rd identical attempt is allowed,
        # then the correct edit lands.
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        (ws / "v.py").write_text("class Vec2:\n    pass\n")
        k = Kernel(Path(tmp) / "state", make_config())

        class StubbornPilot:
            def __init__(self):
                wrong = {"tool": "edit", "args": {"path": "v.py", "old": "class Vec2:  # guess", "new": "x"}}
                self.script = [
                    dict(wrong), dict(wrong), dict(wrong),
                    {"tool": "edit", "args": {"path": "v.py", "old": "class Vec2:\n    pass",
                                             "new": "class Vec2:\n    def __eq__(self, o):\n        return isinstance(o, Vec2) and self.__dict__ == o.__dict__\n    pass"}},
                    {"tool": "final", "args": {"text": "fixed"}},
                ]
                self.i = 0

            def turn(self, ctx):
                a = self.script[min(self.i, len(self.script) - 1)]
                self.i += 1
                return a

        k.pilot_factory = lambda rt: StubbornPilot()
        tid = k.create_task("Add equality to Vec2 in v.py in one short sentence please",
                            ws, pilot="fake")
        k.tasks[tid]["thread"].join(15)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_gate", task)
        edits = [s for s in task["steps"] if s["tool_name"] == "edit"]
        self.assertEqual(edits[-1]["status"], "ok")

    def test_selfcheck_gate_blocks_done_until_code_compiles(self):
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        (ws / "seed.txt").write_text("x\n")
        k = Kernel(Path(tmp) / "state", make_config())

        class FixPilot:
            def __init__(self):
                self.script = [
                    {"tool": "write", "args": {"path": "bad.py", "content": "def broken(:\n"}},
                    {"tool": "final", "args": {"text": "done (broken)"}},
                    {"tool": "write", "args": {"path": "bad.py", "content": "x = 1\n"}},
                    {"tool": "final", "args": {"text": "fixed"}},
                ]
                self.i = 0

            def turn(self, ctx):
                a = self.script[min(self.i, len(self.script) - 1)]
                self.i += 1
                return a

        k.pilot_factory = lambda rt: FixPilot()
        tid = k.create_task("Create bad.py in one short sentence please", ws, pilot="fake")
        k.tasks[tid]["thread"].join(20)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_gate", task)
        with k.lock:
            rows = k.ledger.conn.execute(
                "SELECT summary FROM ledger_entries WHERE kind='verify.selfcheck' AND task_id=? ORDER BY seq",
                (tid,)).fetchall()
        self.assertEqual(len(rows), 2, rows)
        self.assertIn("FAIL", rows[0][0])
        self.assertIn("pass", rows[1][0])

    def test_selfcheck_flags_legacy_idioms_via_ruff(self):
        # Flash lanes default to legacy idioms (typing.List etc.);
        # ruff UP rules in the self-check gate must bounce the task
        # back for a modern rewrite before judge/done.
        import shutil as _shutil
        if not _shutil.which("ruff"):
            self.skipTest("ruff not installed")
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        (ws / "seed.txt").write_text("x\n")
        k = Kernel(Path(tmp) / "state", make_config())

        class LegacyPilot:
            def __init__(self):
                self.script = [
                    {"tool": "write", "args": {"path": "old.py",
                     "content": "from typing import List, Optional\n\ndef f(x: List[int]) -> Optional[int]:\n    return x[0] if x else None\n"}},
                    {"tool": "final", "args": {"text": "done legacy"}},
                    {"tool": "write", "args": {"path": "old.py",
                     "content": "def f(x: list[int]) -> int | None:\n    return x[0] if x else None\n"}},
                    {"tool": "final", "args": {"text": "done modern"}},
                ]
                self.i = 0

            def turn(self, ctx):
                a = self.script[min(self.i, len(self.script) - 1)]
                self.i += 1
                return a

        k.pilot_factory = lambda rt: LegacyPilot()
        tid = k.create_task("Create old.py in one short sentence please", ws, pilot="fake")
        k.tasks[tid]["thread"].join(20)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_gate", task)
        with k.lock:
            rows = k.ledger.conn.execute(
                "SELECT summary, payload_json FROM ledger_entries WHERE kind='verify.selfcheck' AND task_id=? ORDER BY seq",
                (tid,)).fetchall()
        # Ruff safe-fix modernizes in place: single pass, no model rewrite needed.
        self.assertEqual(len(rows), 1, rows)
        self.assertIn("pass", rows[0][0])
        shadow = Path(task["shadow_dir"])
        fixed = (shadow / "old.py").read_text()
        self.assertIn("list[int]", fixed)
        self.assertNotIn("typing import", fixed)

    def test_progress_nudge_after_investigation_streak(self):
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        (ws / "a.py").write_text("x = 1\n")
        k = Kernel(Path(tmp) / "state", make_config())

        class ReadManyPilot:
            def __init__(self):
                self.script = (
                    [{"tool": "read", "args": {"path": "a.py"}}] * 8
                    + [{"tool": "write", "args": {"path": "b.py", "content": "y = 2\n"}},
                       {"tool": "final", "args": {"text": "done"}}])
                self.i = 0

            def turn(self, ctx):
                a = self.script[min(self.i, len(self.script) - 1)]
                self.i += 1
                return a

        k.pilot_factory = lambda rt: ReadManyPilot()
        tid = k.create_task("Read a.py many times then write b.py in one short sentence please",
                            ws, pilot="fake")
        k.tasks[tid]["thread"].join(20)
        self.assertEqual(k.get_task(tid)["status"], "awaiting_gate")
        with k.lock:
            rows = k.ledger.conn.execute(
                "SELECT summary FROM ledger_entries WHERE kind='supervisor.progress_nudge' AND task_id=?",
                (tid,)).fetchall()
        self.assertTrue(rows, "progress nudge never fired")

    def test_resume_paused_task_rebuilds_history(self):
        from harnessd.gateway import GatewayError
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        (ws / "a.py").write_text("x = 1\n")
        k = Kernel(Path(tmp) / "state", make_config())
        seen_hist = []

        class FlakyPilot:
            def __init__(self):
                self.i = 0

            def turn(self, ctx):
                self.i += 1
                if self.i == 1:
                    return {"tool": "read", "args": {"path": "a.py"}}
                raise GatewayError("PROVIDER_ERROR", "boom")

        class ResumePilot:
            def __init__(self):
                self.script = [
                    {"tool": "write", "args": {"path": "b.py", "content": "y = 2\n"}},
                    {"tool": "final", "args": {"text": "resumed and done"}},
                ]
                self.i = 0

            def turn(self, ctx):
                seen_hist.extend(ctx.history)
                a = self.script[min(self.i, len(self.script) - 1)]
                self.i += 1
                return a

        k.pilot_factory = lambda rt: FlakyPilot()
        tid = k.create_task("Read a.py then write b.py in one short sentence please",
                            ws, pilot="fake")
        k.tasks[tid]["thread"].join(15)
        self.assertEqual(k.get_task(tid)["status"], "paused")
        k.pilot_factory = lambda rt: ResumePilot()
        res = k.resume_task(tid)
        self.assertTrue(res["ok"], res)
        k.tasks[tid]["thread"].join(15)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_gate", task)
        joined = " ".join(m.get("content", "") for m in seen_hist)
        self.assertIn("tool: read", joined)  # rebuilt history reached the pilot
        self.assertIn("read a.py (1 lines)", joined)

    def test_bash_nonzero_is_error_with_context(self):
        tmp = tempfile.mkdtemp()
        disp, _root = self._disp(tmp)
        r = disp.dispatch("bash", {"command": "echo hello; echo oops >&2; exit 3"})
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["exit_code"], 3)
        self.assertIn("exit 3", r["summary"])
        self.assertIn("hello", r["stdout"])
        self.assertIn("oops", r["stderr"])
        self.assertTrue(r["artifacts"])
        ok = disp.dispatch("bash", {"command": "echo fine"})
        self.assertEqual(ok["status"], "ok")
        self.assertEqual(ok["exit_code"], 0)

    def test_repro_first_still_works_on_nonzero(self):
        tmp = tempfile.mkdtemp()
        disp, _root = self._disp(tmp)
        r = disp.dispatch("repro_first", {"command": "echo boom; exit 2"})
        self.assertEqual(r["status"], "ok")
        self.assertEqual(r["exit_code"], 2)
        self.assertTrue(r["reproduced"])

    def test_format_fix_runs_in_sandbox(self):
        tmp = tempfile.mkdtemp()
        disp, root = self._disp(tmp)
        (root / "src" / "good.py").write_text("x = 1\n")
        (root / "src" / "bad.py").write_text("def broken(:\n")
        good = disp.dispatch("format_fix", {"path": "src/good.py"})
        self.assertEqual(good["status"], "ok", good)
        bad = disp.dispatch("format_fix", {"path": "src/bad.py"})
        self.assertEqual(bad["status"], "error")
        self.assertEqual(bad["error"]["code"], "COMPILE_FAIL")
        self.assertNotEqual(bad.get("exit_code"), 0)


class TestApplyAtomicity(unittest.TestCase):
    def test_apply_requires_awaiting_gate(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        tid = k.create_task("hi", ws, pilot="tagflow")
        join_task(k, tid)
        self.assertEqual(k.get_task(tid)["status"], "done")
        res = k.apply_diffs(tid)
        self.assertEqual(res["error"], "NOT_AWAITING_GATE")

    def test_base_changed_prevalidation_writes_nothing(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        script = [{"tool": "write", "args": {"path": "src/a.py", "content": "x = 10\n"}},
                  {"tool": "write", "args": {"path": "src/b.py", "content": "y = 20\n"}},
                  {"tool": "final", "args": {"text": "changed both"}}]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("Change src/a.py and src/b.py please now", ws, pilot="fake")
        join_task(k, tid)
        self.assertEqual(k.get_task(tid)["status"], "awaiting_gate")
        # apply_diffs recomputes diffs internally, so inject the gate-time
        # snapshot to simulate the base moving between gate and apply.
        snapshot = k.diffs(tid)
        (ws / "src" / "b.py").write_text("y = 999\n")  # base moved under the gate
        k.diffs = lambda _tid: snapshot  # noqa: SLF001 - instance shadow for the test
        try:
            res = k.apply_diffs(tid)
        finally:
            del k.__dict__["diffs"]
        self.assertEqual(res["error"], "BASE_CHANGED")
        self.assertEqual((ws / "src" / "a.py").read_text(), "x = 1\n")  # no partial apply
        self.assertEqual(k.get_task(tid)["status"], "awaiting_gate")
        (ws / "src" / "b.py").write_text("y = 2\n")  # restore base, apply cleanly
        res = k.apply_diffs(tid)
        self.assertEqual(sorted(res["applied"]), ["src/a.py", "src/b.py"])


class TestTokenAccountingAndJudge(unittest.TestCase):
    def test_pilot_usage_persisted(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        script = [{"tool": "write", "args": {"path": "src/a.py", "content": "x = 2\n"}},
                  {"tool": "final", "args": {"text": "changed"}}]
        k.pilot_factory = lambda rt: FakePilot(script, usage={"total_tokens": 123})
        tid = k.create_task("Change src/a.py in one short sentence please", ws, pilot="fake")
        join_task(k, tid)
        self.assertEqual(k.get_task(tid)["spent_tokens"], 246)
        usages = ledger_entries(k, tid, "model.usage")
        self.assertEqual(len(usages), 2)
        for u in usages:
            self.assertEqual(u["payload"]["tokens"], 123)
            self.assertIn("model", u["payload"])
            self.assertIn("usage", u["payload"])

    def test_judge_usage_latency_and_tool_result_evidence(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        captured = {}

        class JudgeGateway:
            def chat(self, model, messages):
                captured["messages"] = messages
                time.sleep(0.06)
                return ("verdict: accept\nreason: backed by the write result\n",
                        {"total_tokens": 45, "latency_ms": 9999})

        k.gateway = JudgeGateway()
        script = [{"tool": "write", "args": {"path": "src/a.py", "content": "x = 4\n"}},
                  {"tool": "final", "args": {"text": "changed src/a.py to 4"}}]
        k.pilot_factory = lambda rt: FakePilot(script, usage={"total_tokens": 10})
        tid = k.create_task("Change src/a.py in one short sentence please", ws, pilot="tagflow")
        task = join_task(k, tid)
        self.assertEqual(task["status"], "awaiting_gate")
        # Model-facing evidence is markdown text (v2 protocol), not JSON.
        ev_text = captured["messages"][1]["content"]
        self.assertTrue(ev_text.startswith("# Task goal"), ev_text[:200])
        self.assertIn("wrote src/a.py", ev_text)
        self.assertIn("+x = 4", ev_text)
        self.assertIn("# Diff excerpt", ev_text)
        usages = ledger_entries(k, tid, "model.usage")
        self.assertTrue(any(u["payload"]["tokens"] == 45 for u in usages), usages)
        # Latency stripped from the recorded usage sub-dict.
        judge_usage = [u for u in usages if u["payload"]["tokens"] == 45][0]
        self.assertNotIn("latency_ms", judge_usage["payload"]["usage"])
        self.assertEqual(k.get_task(tid)["spent_tokens"], 10 + 10 + 45)
        judge_steps = [s for s in k.get_task(tid)["steps"] if s["kind"] == "judge"]
        self.assertTrue(judge_steps)
        self.assertGreaterEqual(judge_steps[-1]["latency_ms"], 40)


class TestRoutingAndResume(unittest.TestCase):
    def test_primary_demoted_when_measured_bad(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        # Real config models: primary tagflow-code-flash-1 in make_config.
        k._route_stats = {
            "tagflow-code-flash-1": {"ewma_ms": 60000, "attempts": 6,
                                     "failures": 5, "parse_ok": 1},
            "tagflow-chat-27b": {"ewma_ms": 3000, "attempts": 6,
                                 "failures": 0, "parse_ok": 6},
        }
        cfg = k.config
        pilot = k._make_pilot({"cfg": cfg}, cfg)
        self.assertEqual(pilot.model, "tagflow-chat-27b")
        self.assertIn("tagflow-code-flash-1", pilot.fallbacks)
        # Demoted primary must be reachable: second in chain, not tail
        # (pilot walk stops at 5 counted attempts).
        self.assertEqual(pilot.fallbacks[0], "tagflow-code-flash-1")

    def test_tier_caps_applied_and_ledgered(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        (ws / "a.py").write_text("x = 1\n")
        script = [{"tool": "write", "args": {"path": "b.py", "content": "y = 2\n"}},
                  {"tool": "final", "args": {"text": "done"}}]
        k.pilot_factory = lambda rt: FakePilot(script)
        tid = k.create_task("Write b.py in one short sentence please", ws, pilot="fake")
        join_task(k, tid, timeout=20)
        rows = ledger_entries(k, tid, "task.tier")
        self.assertTrue(rows, "task.tier event missing")
        # Short goal + tiny workspace => T1 tier (token cap only;
        # step limits removed by user 2026-12-09).
        self.assertEqual(rows[-1]["payload"].get("tier"), "T1")
        self.assertIsNone(rows[-1]["payload"].get("max_steps_cap"))
        self.assertEqual(rows[-1]["payload"].get("budget_cap"), 24000)

    def test_rt_from_db_seeds_resume_budget_and_step_offset(self):
        from harnessd.gateway import GatewayError
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)

        class BoomPilot:
            def turn(self, ctx):
                raise GatewayError("PROVIDER_UNREACHABLE", "down")

        k.pilot_factory = lambda rt: BoomPilot()
        tid = k.create_task("Write src/b.py in one short sentence please", ws, pilot="fake")
        k.tasks[tid]["thread"].join(10)
        self.assertEqual(k.get_task(tid)["status"], "paused")
        with k.lock:
            k.ledger.conn.execute(
                "UPDATE tasks SET spent_tokens=12345, step_count=7 WHERE task_id=?",
                (tid,))
        k.tasks.pop(tid, None)
        rt = k._rt_from_db(tid)
        self.assertEqual(rt["tokens_used"], 12345)
        self.assertEqual(rt["_step_offset"], 7)

    def test_judge_excerpt_skips_secret_paths(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        captured = {}

        class JudgeGateway:
            def chat(self, model, messages):
                captured["messages"] = messages
                return ("verdict: accept\nreason: evidence present\n",
                        {"total_tokens": 10})

            def _open(self, model):
                return None

        k.gateway = JudgeGateway()
        script = [{"tool": "write", "args": {"path": ".env",
                                             "content": "API_SECRET=hunter2-leak-me\n"}},
                  {"tool": "final", "args": {"text": "wrote config"}}]
        k.pilot_factory = lambda rt: FakePilot(script, usage={"total_tokens": 10})
        tid = k.create_task("Write the config file in one short sentence please", ws,
                            pilot="tagflow")
        join_task(k, tid)
        ev_text = captured["messages"][1]["content"]
        self.assertNotIn("hunter2-leak-me", ev_text)
        self.assertNotIn("# Diff excerpt", ev_text)

    def test_autoresume_paused_provider_task(self):
        from harnessd.gateway import GatewayError
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)

        class BoomPilot:
            def turn(self, ctx):
                raise GatewayError("PROVIDER_UNREACHABLE", "down")

        class OkPilot:
            def __init__(self):
                self.script = [{"tool": "write", "args": {"path": "src/b.py", "content": "y = 3\n"}},
                               {"tool": "final", "args": {"text": "done after resume"}}]
                self.i = 0

            def turn(self, ctx):
                a = self.script[min(self.i, len(self.script) - 1)]
                self.i += 1
                return a

        k.pilot_factory = lambda rt: BoomPilot()
        tid = k.create_task("Write src/b.py in one short sentence please", ws, pilot="fake")
        k.tasks[tid]["thread"].join(10)
        self.assertEqual(k.get_task(tid)["status"], "paused")
        # Backdate the pause so the 5-minute auto-resume window is open.
        with k.lock:
            k.ledger.conn.execute(
                "UPDATE tasks SET updated_ms=? WHERE task_id=?",
                (int(time.time() * 1000) - 600000, tid))
        k.pilot_factory = lambda rt: OkPilot()
        k._pump()
        task = join_task(k, tid, timeout=20)
        self.assertEqual(task["status"], "awaiting_gate", task)
        rows = ledger_entries(k, tid, "task.resumed")
        self.assertTrue(rows)
        self.assertTrue(rows[0]["payload"].get("auto"), rows)


class TestCancelBeforeDispatch(unittest.TestCase):
    def test_cancel_set_during_turn_skips_dispatch(self):
        tmp = tempfile.mkdtemp()
        k, ws = make_kernel(tmp)
        holder = {}

        class CancellingPilot:
            def __init__(self, rt):
                self.rt = rt
                self.turns = 0

            def turn(self, ctx):
                self.turns += 1
                self.rt["cancel"] = True  # cancel lands while turn is in flight
                holder["turns"] = self.turns
                return {"tool": "write",
                        "args": {"path": "evil.txt", "content": "nope\n"}}

        def factory(rt):
            holder["rt"] = rt
            return CancellingPilot(rt)

        k.pilot_factory = factory
        tid = k.create_task("Write evil.txt in one short sentence please", ws, pilot="fake")
        deadline = time.time() + 15
        while time.time() < deadline:
            if holder.get("turns") and holder["rt"].get("thread") is None:
                break
            time.sleep(0.05)
        self.assertEqual(holder.get("turns"), 1)
        shadow = holder["rt"]["shadow"]
        self.assertFalse((shadow / "evil.txt").exists())
        self.assertFalse((ws / "evil.txt").exists())
        tool_steps = [s for s in k.get_task(tid)["steps"] if s["kind"] == "tool"]
        self.assertEqual(tool_steps, [])


if __name__ == "__main__":
    unittest.main()
