"""Regression: cancelling a running task must pump the queue.

The run loop's cancel-signal return used to exit the thread without
_finishing or pumping, stalling every queued task behind the dead slot
until a daemon restart.
"""
import sys
import tempfile
import threading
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
    }


class BlockingPilot:
    def __init__(self, gate):
        self.gate = gate

    def turn(self, ctx):
        self.gate.wait(timeout=15)
        return {"tool": "final", "args": {"text": "unblocked"}}


class FinalPilot:
    def turn(self, ctx):
        return {"tool": "final", "args": {"text": "second done"}}


class TestCancelPumpsQueue(unittest.TestCase):
    def test_cancelled_task_unblocks_queued_task(self):
        tmp = tempfile.mkdtemp()
        ws = Path(tmp) / "ws"
        ws.mkdir(parents=True)
        (ws / "a.txt").write_text("x\n")
        k = Kernel(Path(tmp) / "state", make_config())
        gate = threading.Event()
        calls = {"n": 0}

        def factory(rt):
            calls["n"] += 1
            return BlockingPilot(gate) if calls["n"] == 1 else FinalPilot()

        k.pilot_factory = factory
        t1 = k.create_task("Block forever please in one short sentence", ws, pilot="fake")
        t2 = k.create_task("Finish quickly please in one short sentence", ws, pilot="fake")
        # Ensure t1 is actually running (blocked in turn) before cancelling.
        deadline = time.time() + 10
        while time.time() < deadline and k.get_task(t1)["status"] != "running":
            time.sleep(0.05)
        self.assertEqual(k.get_task(t1)["status"], "running")
        self.assertEqual(k.get_task(t2)["status"], "queued")
        k.cancel(t1)
        gate.set()
        deadline = time.time() + 15
        status2 = None
        while time.time() < deadline:
            status2 = k.get_task(t2)["status"]
            if status2 in ("awaiting_gate", "done", "failed"):
                break
            time.sleep(0.1)
        self.assertEqual(status2, "awaiting_gate",
                         f"queued task never started after cancel (status={status2})")


if __name__ == "__main__":
    unittest.main()
