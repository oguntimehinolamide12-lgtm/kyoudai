"""PTY terminal sessions: manager + API (spawn/input/output/kill, cwd confinement)."""
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.api import ApiServer  # noqa: E402
from harnessd.terminal import TerminalManager, TerminalUnavailable  # noqa: E402


class FakeKernelTerm:
    def __init__(self, base):
        self.base = Path(base)


class TestTerminalManager(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.proj = self.tmp / "proj"
        self.proj.mkdir()
        self.mgr = TerminalManager(self.tmp, default_cwd=self.proj)
        patcher = mock.patch.dict(os.environ, {"SHELL": "/bin/sh"})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._kill_all)

    def _kill_all(self):
        for info in self.mgr.list_sessions():
            try:
                self.mgr.kill(info["id"])
            except Exception:
                pass

    def _wait_for(self, sid, needle, timeout=5.0):
        cursor = 0
        seen = ""
        deadline = time.time() + timeout
        while time.time() < deadline:
            out = self.mgr.get_output(sid, cursor)
            cursor = out["cursor"]
            seen += out["output"]
            if needle in seen:
                return seen
            time.sleep(0.05)
        self.fail(f"timed out waiting for {needle!r}; saw: {seen!r}")

    def test_agents_catalog_has_shell(self):
        agents = {a["id"]: a for a in self.mgr.agents()}
        self.assertTrue(agents["shell"]["available"])
        self.assertIn("opencode", agents)
        self.assertEqual(agents["opencode"]["available"],
                         shutil.which("opencode") is not None)

    def test_spawn_shell_echo_cursor_and_kill(self):
        info = self.mgr.spawn("shell", cwd=str(self.proj))
        self.assertTrue(info["alive"])
        self.assertEqual(info["kind"], "shell")
        self.mgr.write_input(info["id"], "echo marker-$((40+2))\n")
        seen = self._wait_for(info["id"], "marker-42")
        self.assertIn("marker-42", seen)
        cursor = self.mgr.get_output(info["id"])["cursor"]
        self.mgr.write_input(info["id"], "echo second-$((20+22))\n")
        self._wait_for(info["id"], "second-42")
        tail = self.mgr.get_output(info["id"], cursor)
        self.assertIn("second-42", tail["output"])
        self.assertNotIn("marker-42", tail["output"])
        gone = self.mgr.kill(info["id"])
        self.assertTrue(gone["removed"])
        self.assertEqual(self.mgr.list_sessions(), [])

    def test_cwd_escape_rejected(self):
        with self.assertRaises(ValueError):
            self.mgr.spawn("shell", cwd="/etc")

    def test_unknown_kind_rejected(self):
        with self.assertRaises(ValueError):
            self.mgr.spawn("nope-terminal-kind", cwd=str(self.proj))

    def test_unavailable_agent_raises(self):
        if shutil.which("claude"):
            self.skipTest("claude is installed on this machine")
        with self.assertRaises(TerminalUnavailable):
            self.mgr.spawn("claude", cwd=str(self.proj))


class TestTerminalApi(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.proj = self.tmp / "proj"
        self.proj.mkdir()
        saved = os.environ.pop("KYOUDAI_TOKEN", None)
        self.addCleanup(self._restore_token, saved)
        # Tokenless dev mode is now opt-in (auto-token seal by default).
        _atl = os.environ.get("KYOUDAI_ALLOW_TOKENLESS")
        os.environ["KYOUDAI_ALLOW_TOKENLESS"] = "1"
        self.addCleanup(self._restore_atl, _atl)
        patcher = mock.patch.dict(os.environ, {"SHELL": "/bin/sh"})
        patcher.start()
        self.addCleanup(patcher.stop)
        kernel = FakeKernelTerm(self.proj / "data")
        self.srv = ApiServer(kernel, host="127.0.0.1", port=0)
        self.thread = threading.Thread(
            target=self.srv.server.serve_forever,
            kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        self.addCleanup(self._stop)

    def _restore_token(self, saved):
        if saved is None:
            os.environ.pop("KYOUDAI_TOKEN", None)
        else:
            os.environ["KYOUDAI_TOKEN"] = saved

    def _restore_atl(self, saved):
        if saved is None:
            os.environ.pop("KYOUDAI_ALLOW_TOKENLESS", None)
        else:
            os.environ["KYOUDAI_ALLOW_TOKENLESS"] = saved

    def _stop(self):
        for info in self.srv.terminals.list_sessions():
            try:
                self.srv.terminals.kill(info["id"])
            except Exception:
                pass
        self.srv.server.shutdown()
        self.srv.server.server_close()

    def req(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.srv.port, timeout=10)
        try:
            payload = json.dumps(body) if body is not None else None
            headers = {"Content-Type": "application/json"} if payload else {}
            conn.request(method, path, body=payload, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, json.loads(raw.decode()) if raw else {}
        finally:
            conn.close()

    def test_agents_endpoint(self):
        status, body = self.req("GET", "/api/terminal/agents")
        self.assertEqual(status, 200)
        agents = {a["id"]: a for a in body["agents"]}
        self.assertTrue(agents["shell"]["available"])
        self.assertEqual(agents["opencode"]["available"],
                         shutil.which("opencode") is not None)

    def test_spawn_input_output_kill_flow(self):
        status, info = self.req("POST", "/api/terminal/sessions",
                                {"kind": "shell", "cwd": str(self.proj)})
        self.assertEqual(status, 201, info)
        sid = info["id"]
        status, _ = self.req("POST", f"/api/terminal/sessions/{sid}/input",
                             {"data": "echo api-$((40+2))\n"})
        self.assertEqual(status, 200)
        cursor, seen, deadline = 0, "", time.time() + 5
        while time.time() < deadline and "api-42" not in seen:
            status, out = self.req("GET", f"/api/terminal/sessions/{sid}?cursor={cursor}")
            self.assertEqual(status, 200)
            cursor = out["cursor"]
            seen += out["output"]
            time.sleep(0.05)
        self.assertIn("api-42", seen)
        status, gone = self.req("POST", f"/api/terminal/sessions/{sid}/kill", {})
        self.assertEqual(status, 200)
        self.assertTrue(gone["removed"])
        status, _ = self.req("GET", f"/api/terminal/sessions/{sid}")
        self.assertEqual(status, 404)

    def test_spawn_rejects_bad_cwd_and_unavailable_agent(self):
        status, body = self.req("POST", "/api/terminal/sessions",
                                {"kind": "shell", "cwd": "/etc"})
        self.assertEqual(status, 400)
        self.assertIn("escapes", body["error"]["message"])
        if not shutil.which("claude"):
            status, body = self.req("POST", "/api/terminal/sessions",
                                    {"kind": "claude", "cwd": str(self.proj)})
            self.assertEqual(status, 404)
            self.assertEqual(body["error"]["code"], "AGENT_NOT_AVAILABLE")


if __name__ == "__main__":
    unittest.main()
