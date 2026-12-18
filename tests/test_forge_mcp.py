"""Forge + MCP gateway: skill drafts/eval/promote gate, stdio MCP calls."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd.forge import SkillForge  # noqa: E402
from harnessd.mcp_gateway import McpGateway  # noqa: E402


FAKE_MCP = '''
import sys, json
for line in sys.stdin:
    try:
        m = json.loads(line)
    except Exception:
        continue
    method = m.get("method")
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": m.get("id"), "result": {"protocolVersion": "2024-11-05", "capabilities": {}, "serverInfo": {"name": "fake", "version": "1"}}}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": m.get("id"), "result": {"tools": [{"name": "echo", "description": "echo back"}]}}
    elif method == "tools/call":
        msg = (m.get("params") or {}).get("arguments", {}).get("msg", "")
        resp = {"jsonrpc": "2.0", "id": m.get("id"), "result": {"content": [{"type": "text", "text": "echo:" + str(msg)}, {"type": "image", "data": "xxxx", "mimeType": "image/png"}], "structuredContent": {"items": [{"type": "image", "data": "yyyy"}, {"type": "text", "text": "nested-ok"}]}}}
    else:
        continue
    sys.stdout.write(json.dumps(resp) + "\\n")
    sys.stdout.flush()
'''


class TestSkillForge(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.base = self.tmp / "state"
        self.forge = SkillForge(self.base)
        # Corpus resolved as base.parent/corpus/cases; share >=2 long terms
        # ("session", "expiry", "handling") with the draft below.
        cases = self.tmp / "corpus" / "cases"
        cases.mkdir(parents=True)
        (cases / "C-001.json").write_text(json.dumps({
            "case_id": "C-001",
            "prompt": "session expiry handling regression in src/session.py",
            "title": "session expiry handling",
        }), encoding="utf-8")

    def _task(self):
        return {
            "task_id": "TSK-2001",
            "goal": "Fix session expiry handling in src/session.py",
            "status": "done",
            "outcome": ("Fixed session expiry handling and verified the "
                        "session refresh flow with regression tests passing"),
        }

    def _steps(self):
        return [{"tool_name": "read"}, {"tool_name": "edit"},
                {"tool_name": "bash"}, {"tool_name": "final"}]

    def test_draft_sections(self):
        draft = self.forge.draft_from_task(self._task(), self._steps())
        self.assertEqual(draft["status"], "draft")
        self.assertTrue(draft["id"].startswith("tsk-2001-fix-session-expiry"))
        self.assertEqual(draft["name"], "fix-session-expiry-handling-in-src-session-py")
        path = Path(draft["path"])
        self.assertEqual(path, self.base / "skill_drafts" / draft["id"] / "SKILL.md")
        text = path.read_text(encoding="utf-8")
        self.assertIn("---\nname: ", text)
        self.assertIn("tags: [draft, forged]", text)
        self.assertIn("## When to use", text)
        self.assertIn("Fix session expiry handling in src/session.py", text)
        self.assertIn("## Procedure", text)
        self.assertIn("1. read", text)
        self.assertIn("2. edit", text)
        self.assertIn("3. bash", text)
        self.assertIn("4. final", text)
        self.assertIn("## Outcome", text)
        self.assertIn("Fixed session expiry handling", text)
        self.assertIn("DRAFT", text)
        drafts = self.forge.list_drafts()
        self.assertEqual([d["id"] for d in drafts], [draft["id"]])
        self.assertEqual(drafts[0]["status"], "draft")

    def test_eval_pass_promote_and_gate(self):
        draft = self.forge.draft_from_task(self._task(), self._steps())
        # Gate: promotion without eval is blocked.
        blocked = self.forge.promote(draft["id"])
        self.assertEqual(blocked.get("error"), "EVAL_REQUIRED")
        promoted_path = self.base / "skills" / draft["id"] / "SKILL.md"
        self.assertFalse(promoted_path.exists())

        ev = self.forge.shadow_eval(draft["id"])
        self.assertEqual(ev["id"], draft["id"])
        self.assertEqual(ev["verdict"], "pass", ev)
        self.assertTrue(ev["structural_only"])
        self.assertFalse(ev["corpus_gated"])
        self.assertGreaterEqual(ev["corpus_matches"], 1)
        self.assertTrue(all(ev["checks"].values()), ev["checks"])
        self.assertEqual(set(ev["checks"]),
                         {"has_when", "has_procedure", "has_outcome",
                          "length_ok", "no_secrets"})
        eval_path = Path(draft["path"]).parent / "eval.json"
        self.assertTrue(eval_path.is_file())
        self.assertEqual(json.loads(eval_path.read_text(encoding="utf-8"))["verdict"],
                         "pass")

        promoted = self.forge.promote(draft["id"])
        self.assertTrue(promoted["ok"], promoted)
        self.assertEqual(promoted["status"], "promoted")
        self.assertEqual(promoted["id"], draft["id"])
        self.assertTrue(Path(promoted["path"]).is_file())
        self.assertEqual(Path(promoted["path"]).read_text(encoding="utf-8"),
                         Path(draft["path"]).read_text(encoding="utf-8"))

    def test_missing_draft_and_failed_eval_gate(self):
        self.assertEqual(self.forge.shadow_eval("nope-not-real")["error"], "NOT_FOUND")
        self.assertEqual(self.forge.promote("nope-not-real")["error"], "NOT_FOUND")

        draft = self.forge.draft_from_task(self._task(), self._steps())
        eval_path = Path(draft["path"]).parent / "eval.json"
        eval_path.write_text(json.dumps({"verdict": "fail"}), encoding="utf-8")
        blocked = self.forge.promote(draft["id"])
        self.assertEqual(blocked.get("error"), "EVAL_NOT_PASSED")


class TestMcpGateway(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.state = self.tmp / "state"
        self.gateway = McpGateway(self.state)
        self.addCleanup(self.gateway.close_all)
        self.server = self.tmp / "fake_mcp.py"
        self.server.write_text(FAKE_MCP, encoding="utf-8")
        self.cmd = [sys.executable, str(self.server)]

    def test_register_tools_call_strips_image(self):
        r = self.gateway.register("fake", self.cmd)
        self.assertEqual(r["status"], "ok", r)
        self.assertIsNone(r["error"])

        servers = self.gateway.list_servers()
        self.assertEqual(len(servers), 1)
        self.assertEqual(servers[0]["name"], "fake")
        self.assertFalse(servers[0]["suspended"])
        self.assertEqual(servers[0]["command"], self.cmd)
        self.assertTrue(servers[0]["hash"])
        reg = json.loads((self.state / "mcp" / "servers.json")
                         .read_text(encoding="utf-8"))
        self.assertEqual(reg["fake"]["command"], self.cmd)
        self.assertEqual(reg["fake"]["hash"], servers[0]["hash"])
        self.assertIn("registered_ms", reg["fake"])

        tools = self.gateway.tools("fake")
        self.assertEqual([t["name"] for t in tools], ["echo"])
        all_tools = self.gateway.list_all_tools()
        self.assertEqual(all_tools,
                         [{"tool": "mcp:fake:echo", "description": "echo back"}])

        res = self.gateway.call("fake", "echo", {"msg": "hello"})
        self.assertEqual(res["status"], "ok", res)
        self.assertIn("echo:hello", res["summary"])
        dumped = json.dumps(res["mcp_result"])
        self.assertNotIn("image", dumped)
        self.assertNotIn("xxxx", dumped)
        self.assertNotIn("yyyy", dumped)

    def test_idempotent_register_and_drift_suspends(self):
        self.assertEqual(self.gateway.register("fake", self.cmd)["status"], "ok")
        again = self.gateway.register("fake", list(self.cmd))
        self.assertEqual(again["status"], "ok", again)

        drift = self.gateway.register(
            "fake", [sys.executable, str(self.server), "--changed"])
        self.assertEqual(drift["status"], "error")
        self.assertEqual(drift["error"]["code"], "SCHEMA_DRIFT")
        servers = self.gateway.list_servers()
        self.assertTrue(servers[0]["suspended"])
        self.assertEqual(self.gateway.list_all_tools(), [])
        with self.assertRaises(RuntimeError):
            self.gateway.tools("fake")
        res = self.gateway.call("fake", "echo", {"msg": "hello"})
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["error"]["code"], "MCP_ERROR")

    def test_banned_browser_automation_rejected(self):
        r = self.gateway.register("pw", ["playwright-mcp", "--browser", "chromium"])
        self.assertEqual(r["status"], "error")
        self.assertEqual(r["error"]["code"], "POLICY_DENY")
        upper = self.gateway.register("pw2", ["PLAYWRIGHT-MCP"])
        self.assertEqual(upper["error"]["code"], "POLICY_DENY")
        self.assertEqual(self.gateway.list_servers(), [])

    def test_empty_and_unknown_server(self):
        self.assertEqual(self.gateway.register("", self.cmd)["status"], "error")
        self.assertEqual(self.gateway.register("empty", [])["status"], "error")

        res = self.gateway.call("nope", "echo", {"msg": "hello"})
        self.assertEqual(res["status"], "error")
        self.assertEqual(res["error"]["code"], "MCP_ERROR")
        with self.assertRaises(RuntimeError):
            self.gateway.tools("nope")
        self.assertEqual(self.gateway.list_all_tools(), [])


if __name__ == "__main__":
    unittest.main()
