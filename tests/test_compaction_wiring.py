"""Kernel wiring: auto-compaction fires inside the run loop and is ledgered.

Fake pilot reads three distinct large files under a tiny token budget;
the loop must compact history (ledger kind=context.compacted) and still
finish at the gate instead of pausing on budget.
"""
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
        "limits": {"max_steps": 12, "budget_tokens": 2500, "parallel_tasks": 1,
                   "step_timeout_s": 30, "tool_timeout_s": 10},
        "sandbox": {"tier": 1, "network": "none"},
        "judge": {"enabled": True, "model": "tagflow-chat-27b", "max_reject_rounds": 1},
        "supervisor": {"enabled": True, "soft_cap_ratio": 0.6},
        "tiers": {"grant_tier": 1},
        "privacy": {"enabled": False, "allowed_models": ["tagflow-chat-27b"]},
        "doctor": {"browser_url": "http://127.0.0.1:7613"},
    }


class ScriptPilot:
    def __init__(self, script):
        self.script = list(script)
        self.i = 0

    def turn(self, ctx):
        if self.i >= len(self.script):
            return {"tool": "final", "args": {"text": "__SCRIPT_EXHAUSTED__"}}
        a = self.script[self.i]
        self.i += 1
        return a


class TestCompactionWiring(unittest.TestCase):
    def test_compaction_fires_and_ledgers(self):
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        for n in range(1, 5):
            body = "".join(f"file{n} line {i} {'x' * 40}\n" for i in range(300))
            (ws / f"f{n}.txt").write_text(body)
        k = Kernel(Path(tmp) / "state", make_config())
        script = [{"tool": "read", "args": {"path": f"f{n}.txt"}} for n in range(1, 5)]
        script.append({"tool": "final", "args": {"text": "read them all"}})
        k.pilot_factory = lambda rt: ScriptPilot(script)
        tid = k.create_task("Read files f1.txt f2.txt f3.txt f4.txt one by one in order then finish",
                            ws, pilot="fake", budget_tokens=2500)
        k.tasks[tid]["thread"].join(30)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_gate", task)
        with k.lock:
            rows = k.ledger.conn.execute(
                "SELECT summary FROM ledger_entries WHERE kind='context.compacted' AND task_id=?",
                (tid,)).fetchall()
        self.assertTrue(rows, "context.compacted ledger entry missing — compaction never fired")
        self.assertIn("tokens before compaction", rows[0][0])


class TestSpendTriggeredCompaction(unittest.TestCase):
    def test_compaction_fires_on_spend_ratio_before_budget_stop(self):
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        for n in range(1, 4):
            (ws / f"g{n}.txt").write_text("".join(f"line {i} {'y' * 30}\n" for i in range(120)))
        k = Kernel(Path(tmp) / "state", make_config())
        script = [
            {"tool": "read", "args": {"path": "g1.txt"},
             "_usage": {"total_tokens": 2000}, "_model": "fake-m"},
            {"tool": "read", "args": {"path": "g2.txt"},
             "_usage": {"total_tokens": 300}, "_model": "fake-m"},
            {"tool": "final", "args": {"text": "read two"}},
        ]
        k.pilot_factory = lambda rt: ScriptPilot(script)
        tid = k.create_task("Read files g1.txt then g2.txt in order then finish",
                            ws, pilot="fake", budget_tokens=2500)
        k.tasks[tid]["thread"].join(30)
        task = k.get_task(tid)
        self.assertEqual(task["status"], "awaiting_gate", task)
        with k.lock:
            rows = k.ledger.conn.execute(
                "SELECT summary FROM ledger_entries WHERE kind='context.compacted' AND task_id=?",
                (tid,)).fetchall()
        self.assertTrue(rows, "spend-triggered compaction never fired")
        self.assertIn("spend-triggered", rows[0][0])


if __name__ == "__main__":
    unittest.main()
