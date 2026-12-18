"""Security hardening: API auth/host/body, MCP locking+ids+env scrub,
gateway breaker lock + single-strike, apply_connection mid-task guard,
browser pinned-fetch fail-closed (no legacy fallback)."""
import http.client
import importlib.util
import io
import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from harnessd import connections as conns  # noqa: E402
from harnessd.api import ApiServer  # noqa: E402
from harnessd.gateway import GatewayError, TagflowGateway  # noqa: E402
from harnessd.mcp_gateway import McpGateway  # noqa: E402

TOKEN = "sekrit-token"


class FakeLedgerApi:
    def __init__(self):
        self.calls = []

    def entries(self, task_id=None, limit=50):
        self.calls.append({"task_id": task_id, "limit": limit})
        return []


class FakeKernelApi:
    def __init__(self):
        self.ledger = FakeLedgerApi()
        self.gateway = SimpleNamespace(
            list_models=lambda: ["m1"])
        self.jobs = {}
        self.create_calls = []
        self.list_tasks_calls = []

    def create_task(self, **kw):
        self.create_calls.append(kw)
        return "TSK-TEST"

    def list_tasks(self, limit=10):
        self.list_tasks_calls.append(limit)
        return []


def start_api(testcase, kernel, token, ui_dir=None):
    """Start ApiServer on an ephemeral port; token=None means unset
    (explicit ALLOW_TOKENLESS dev mode, the opt-in escape hatch)."""
    saved = os.environ.get("KYOUDAI_TOKEN")
    saved_atl = os.environ.get("KYOUDAI_ALLOW_TOKENLESS")
    if token is None:
        os.environ.pop("KYOUDAI_TOKEN", None)
        os.environ["KYOUDAI_ALLOW_TOKENLESS"] = "1"
    else:
        os.environ["KYOUDAI_TOKEN"] = token
        os.environ.pop("KYOUDAI_ALLOW_TOKENLESS", None)
    try:
        srv = ApiServer(kernel, host="127.0.0.1", port=0, ui_dir=ui_dir)
    finally:
        if saved is None:
            os.environ.pop("KYOUDAI_TOKEN", None)
        else:
            os.environ["KYOUDAI_TOKEN"] = saved
        if saved_atl is None:
            os.environ.pop("KYOUDAI_ALLOW_TOKENLESS", None)
        else:
            os.environ["KYOUDAI_ALLOW_TOKENLESS"] = saved_atl
    thread = threading.Thread(target=srv.server.serve_forever,
                              kwargs={"poll_interval": 0.02}, daemon=True)
    thread.start()

    def stop():
        srv.server.shutdown()
        srv.server.server_close()

    testcase.addCleanup(stop)
    return srv


def http_req(srv, method, path, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
    try:
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, data
    finally:
        conn.close()


def http_req_host(srv, host_header, method, path, headers=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=10)
    try:
        conn.putrequest(method, path, skip_host=True, skip_accept_encoding=True)
        conn.putheader("Host", host_header)
        for k, v in (headers or {}).items():
            conn.putheader(k, v)
        if body is not None:
            conn.putheader("Content-Length", str(len(body)))
        conn.endheaders(body)
        resp = conn.getresponse()
        data = resp.read()
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        return resp.status, hdrs, data
    finally:
        conn.close()


def raw_status_and_body(srv, request_bytes):
    with socket.create_connection(("127.0.0.1", srv.port), timeout=10) as sock:
        sock.sendall(request_bytes)
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    raw = b"".join(chunks)
    status = int(raw.split(b" ", 2)[1])
    return status, raw


class TestApiTokenRequired(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        ui = Path(self.tmp.name) / "ui"
        ui.mkdir()
        (ui / "index.html").write_text("<html>ui-ok</html>", encoding="utf-8")
        self.kernel = FakeKernelApi()
        self.srv = start_api(self, self.kernel, TOKEN, ui_dir=ui)

    def test_get_api_requires_token_header_and_bearer(self):
        status, _, _ = http_req(self.srv, "GET", "/api/jobs")
        self.assertEqual(status, 401)
        status, _, _ = http_req(self.srv, "GET", "/api/jobs",
                                {"X-Kyoudai-Token": "wrong"})
        self.assertEqual(status, 401)
        status, _, _ = http_req(self.srv, "GET", "/api/jobs",
                                {"X-Kyoudai-Token": TOKEN})
        self.assertEqual(status, 200)
        status, _, _ = http_req(self.srv, "GET", "/api/jobs",
                                {"Authorization": f"Bearer {TOKEN}"})
        self.assertEqual(status, 200)

    def test_healthz_and_static_public_post_protected(self):
        status, _, _ = http_req(self.srv, "GET", "/healthz")
        self.assertEqual(status, 200)
        status, _, data = http_req(self.srv, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"ui-ok", data)
        body = json.dumps({"goal": "do it"}).encode()
        status, _, _ = http_req(self.srv, "POST", "/api/tasks",
                                {"Content-Type": "application/json"}, body)
        self.assertEqual(status, 401)
        self.assertEqual(self.kernel.create_calls, [])
        status, _, _ = http_req(self.srv, "POST", "/api/tasks",
                                {"Content-Type": "application/json",
                                 "X-Kyoudai-Token": TOKEN}, body)
        self.assertEqual(status, 201)
        self.assertEqual(self.kernel.create_calls[0]["goal"], "do it")

    def test_bad_host_rejected_even_with_token(self):
        status, _, _ = http_req_host(self.srv, "evil.example.com", "GET",
                                     "/api/jobs", {"X-Kyoudai-Token": TOKEN})
        self.assertEqual(status, 403)
        status, _, _ = http_req_host(self.srv, "127.0.0.1.evil.com", "GET",
                                     "/api/jobs", {"X-Kyoudai-Token": TOKEN})
        self.assertEqual(status, 403)
        for good in ("127.0.0.1:17841", "localhost:9999", "[::1]:17841"):
            status, _, _ = http_req_host(self.srv, good, "GET", "/api/jobs",
                                         {"X-Kyoudai-Token": TOKEN})
            self.assertEqual(status, 200, good)

    def test_cors_only_loopback_origin(self):
        for origin in ("http://127.0.0.1:17841", "http://localhost:3000"):
            _, hdrs, _ = http_req(self.srv, "GET", "/api/jobs",
                                  {"X-Kyoudai-Token": TOKEN, "Origin": origin})
            self.assertEqual(hdrs.get("access-control-allow-origin"), origin)
        for origin in ("https://evil.example.com", "http://evil.example.com",
                       "http://127.0.0.1.evil.com", "https://127.0.0.1:17841"):
            _, hdrs, _ = http_req(self.srv, "GET", "/api/jobs",
                                  {"X-Kyoudai-Token": TOKEN, "Origin": origin})
            self.assertNotIn("access-control-allow-origin", hdrs, origin)

    def test_options_preflight_loopback_only(self):
        status, hdrs, _ = http_req(self.srv, "OPTIONS", "/api/tasks",
                                   {"Origin": "http://127.0.0.1:17841"})
        self.assertEqual(status, 204)
        self.assertEqual(hdrs.get("access-control-allow-origin"),
                         "http://127.0.0.1:17841")

    def test_malformed_json_is_400_not_empty_goal(self):
        status, _, data = http_req(self.srv, "POST", "/api/tasks",
                                   {"Content-Type": "application/json",
                                    "X-Kyoudai-Token": TOKEN}, b"{not-json")
        self.assertEqual(status, 400)
        self.assertIn(b"BAD_REQUEST", data)
        self.assertEqual(self.kernel.create_calls, [])

    def test_body_cap_413(self):
        # Raw socket: declare an over-cap Content-Length but send only a
        # prefix — the server must 413 from the header alone, without
        # racing the client still streaming the body (http.client send
        # would intermittently BrokenPipe here).
        import socket
        req = (b"POST /api/tasks HTTP/1.1\r\nHost: 127.0.0.1\r\n"
               b"Content-Type: application/json\r\n"
               b"X-Kyoudai-Token: " + TOKEN.encode() + b"\r\n"
               b"Content-Length: 2097152\r\nConnection: close\r\n\r\n"
               b'{"goal":"' + b"x" * 4096)
        with socket.create_connection(("127.0.0.1", self.srv.port), timeout=10) as s:
            s.sendall(req)
            resp = b""
            while b"\r\n\r\n" not in resp:
                chunk = s.recv(4096)
                if not chunk:
                    break
                resp += chunk
        first_line = resp.split(b"\r\n", 1)[0]
        self.assertIn(b"413", first_line, resp[:200])
        self.assertEqual(self.kernel.create_calls, [])

    def test_content_type_required_when_token_on(self):
        body = json.dumps({"goal": "x"}).encode()
        status, _, _ = http_req(self.srv, "POST", "/api/tasks",
                                {"Content-Type": "text/plain",
                                 "X-Kyoudai-Token": TOKEN}, body)
        self.assertEqual(status, 415)
        self.assertEqual(self.kernel.create_calls, [])
        status, _, _ = http_req(self.srv, "POST", "/api/tasks",
                                {"Content-Type": "application/json; charset=utf-8",
                                 "X-Kyoudai-Token": TOKEN}, body)
        self.assertEqual(status, 201)

    def test_bad_content_length_is_400_json(self):
        req = (b"POST /api/tasks HTTP/1.0\r\nHost: 127.0.0.1\r\n"
               b"X-Kyoudai-Token: " + TOKEN.encode() + b"\r\n"
               b"Content-Type: application/json\r\nContent-Length: abc\r\n\r\n{}")
        status, raw = raw_status_and_body(self.srv, req)
        self.assertEqual(status, 400)
        self.assertIn(b"BAD_REQUEST", raw)

    def test_query_limit_guards(self):
        status, _, _ = http_req(self.srv, "GET", "/api/ledger?limit=abc",
                                {"X-Kyoudai-Token": TOKEN})
        self.assertEqual(status, 200)
        self.assertEqual(self.kernel.ledger.calls[-1]["limit"], 50)
        status, _, _ = http_req(self.srv, "GET", "/api/tasks?limit=xyz",
                                {"X-Kyoudai-Token": TOKEN})
        self.assertEqual(status, 200)
        self.assertEqual(self.kernel.list_tasks_calls[-1], 10)


class TestApiAutoTokenFile(unittest.TestCase):
    def test_token_auto_generated_sealed_and_required(self):
        tmp = tempfile.mkdtemp()
        kernel = FakeKernelApi()
        kernel.base = Path(tmp)
        saved = os.environ.pop("KYOUDAI_TOKEN", None)
        saved_atl = os.environ.pop("KYOUDAI_ALLOW_TOKENLESS", None)
        try:
            srv = ApiServer(kernel, host="127.0.0.1", port=0)
        finally:
            if saved is not None:
                os.environ["KYOUDAI_TOKEN"] = saved
            if saved_atl is not None:
                os.environ["KYOUDAI_ALLOW_TOKENLESS"] = saved_atl
        tpath = Path(tmp) / "api.token"
        try:
            self.assertTrue(tpath.is_file())
            self.assertEqual(tpath.stat().st_mode & 0o777, 0o600)
            token = tpath.read_text().strip()
            self.assertTrue(token)
            thread = threading.Thread(target=srv.server.serve_forever,
                                      kwargs={"poll_interval": 0.02}, daemon=True)
            thread.start()
            try:
                status, _, _ = http_req(srv, "GET", "/api/jobs")
                self.assertEqual(status, 401)
                status, _, _ = http_req(srv, "GET", "/api/jobs",
                                        {"X-Kyoudai-Token": token})
                self.assertEqual(status, 200)
            finally:
                srv.server.shutdown()
        finally:
            srv.server.server_close()
        # Persistence: a fresh ApiServer on the same state dir reuses it.
        srv2 = ApiServer(kernel, host="127.0.0.1", port=0)
        try:
            self.assertEqual(srv2.token,
                             (Path(tmp) / "api.token").read_text().strip())
        finally:
            srv2.server.server_close()


class TestTokenInjectionUiWiring(unittest.TestCase):
    def test_index_injects_token_for_loopback_only(self):
        ui = Path(tempfile.mkdtemp())
        (ui / "index.html").write_text(
            "<html><head><title>x</title></head><body>hi</body></html>")
        kernel = FakeKernelApi()
        srv = start_api(self, kernel, TOKEN, ui_dir=ui)
        status, _h, body = http_req(srv, "GET", "/")
        self.assertEqual(status, 200)
        self.assertIn(b"kyoudai-token", body)
        self.assertIn(TOKEN.encode(), body)
        # Evil Host: page serves but WITHOUT the injected token.
        status, _h, body = http_req_host(srv, "evil.example.com", "GET", "/")
        self.assertEqual(status, 200)
        self.assertNotIn(b"localStorage.setItem('kyoudai-token'", body)


class TestModelsEndpoint(unittest.TestCase):
    def test_models_lists_all_routed_with_primary_first(self):
        kernel = FakeKernelApi()
        kernel.config = {"models": {"primary": "qwen/qwen3.8-27b",
                                    "extra_fallbacks": ["codestral-latest"],
                                    "fallback": []}}
        routes = {"qwen/qwen3.8-27b": ("https://api.groq.com/openai/v1", "k"),
                  "codestral-latest": ("https://api.mistral.ai/v1", "k"),
                  "some/settings-added-model": ("http://127.0.0.1:3001/v1", "k")}
        kernel.gateway = SimpleNamespace(
            routes=routes, models=["qwen/qwen3.8-27b"],
            _route_for=lambda m: routes.get(m, ("http://127.0.0.1:10087/v1", "")),
            list_models=lambda: ["qwen/qwen3.8-27b"])
        srv = start_api(self, kernel, TOKEN)
        status, _h, body = http_req(srv, "GET", "/api/models",
                                    {"X-Kyoudai-Token": TOKEN})
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["primary"], "qwen/qwen3.8-27b")
        ids = [m["id"] for m in data["models"]]
        self.assertEqual(ids[0], "qwen/qwen3.8-27b")
        self.assertIn("codestral-latest", ids)
        self.assertIn("some/settings-added-model", ids)
        by_id = {m["id"]: m for m in data["models"]}
        self.assertIn("groq", by_id["qwen/qwen3.8-27b"]["route"])


class TestWorkspaceAlias(unittest.TestCase):
    def test_workspace_key_alias_honored(self):
        # Regression (bench round invalidated): POST /api/tasks must
        # accept "workspace" as alias for "workspace_dir" instead of
        # silently defaulting to "." (the kyoudai repo root).
        kernel = FakeKernelApi()
        srv = start_api(self, kernel, TOKEN)
        body = json.dumps({"goal": "bench task",
                           "workspace": "/tmp/some-bench-dir"}).encode()
        status, _, _ = http_req(srv, "POST", "/api/tasks",
                                {"Content-Type": "application/json",
                                 "X-Kyoudai-Token": TOKEN}, body)
        self.assertEqual(status, 201)
        self.assertEqual(kernel.create_calls[-1].get("workspace_dir"),
                         "/tmp/some-bench-dir")
        body2 = json.dumps({"goal": "bench task 2",
                            "workspace_dir": "/tmp/other-dir"}).encode()
        status, _, _ = http_req(srv, "POST", "/api/tasks",
                                {"Content-Type": "application/json",
                                 "X-Kyoudai-Token": TOKEN}, body2)
        self.assertEqual(status, 201)
        self.assertEqual(kernel.create_calls[-1].get("workspace_dir"),
                         "/tmp/other-dir")


class TestApiNoTokenDevMode(unittest.TestCase):
    def setUp(self):
        self.kernel = FakeKernelApi()
        self.srv = start_api(self, self.kernel, None)

    def test_no_token_allows_loopback_but_host_still_checked(self):
        status, _, _ = http_req(self.srv, "GET", "/api/jobs")
        self.assertEqual(status, 200)
        status, _, _ = http_req_host(self.srv, "evil.example.com", "GET",
                                     "/api/jobs")
        self.assertEqual(status, 403)

    def test_no_token_lenient_content_type_but_bad_json_400(self):
        body = json.dumps({"goal": "lenient"}).encode()
        status, _, _ = http_req(self.srv, "POST", "/api/tasks",
                                {"Content-Type": "text/plain"}, body)
        self.assertEqual(status, 201)
        status, _, _ = http_req(self.srv, "POST", "/api/tasks",
                                {"Content-Type": "text/plain"}, b"not json")
        self.assertEqual(status, 400)
        self.assertEqual(len(self.kernel.create_calls), 1)

    def test_startup_warning_when_token_unset(self):
        out = io.StringIO()
        saved = os.environ.pop("KYOUDAI_TOKEN", None)
        saved_atl = os.environ.get("KYOUDAI_ALLOW_TOKENLESS")
        os.environ["KYOUDAI_ALLOW_TOKENLESS"] = "1"
        try:
            with redirect_stdout(out):
                srv = ApiServer(FakeKernelApi(), host="127.0.0.1", port=0)
        finally:
            if saved is not None:
                os.environ["KYOUDAI_TOKEN"] = saved
            if saved_atl is None:
                os.environ.pop("KYOUDAI_ALLOW_TOKENLESS", None)
            else:
                os.environ["KYOUDAI_ALLOW_TOKENLESS"] = saved_atl
        try:
            self.assertIn("KYOUDAI_ALLOW_TOKENLESS=1", out.getvalue())
        finally:
            # serve_forever was never started for this instance, so
            # shutdown() would deadlock; server_close() is enough.
            srv.server.server_close()


class TestGatewayBreakerHardening(unittest.TestCase):
    def make_gw(self):
        return TagflowGateway(base_url="http://127.0.0.1:9/v1",
                              api_key="unused-by-stub")

    def test_chat_both_transports_fail_counts_once(self):
        gw = self.make_gw()
        calls = []

        def boom(model, messages, timeout, stream):
            calls.append(stream)
            raise GatewayError("PROVIDER_ERROR", "down")

        gw._request_chat = boom  # noqa: SLF001 - stub transport
        with self.assertRaises(GatewayError):
            gw.chat("m1", [{"role": "user", "content": "hi"}])
        self.assertEqual(calls, [True, False])  # both transports tried
        self.assertEqual(gw.breaker_state("m1")["failures"], 1)
        for _ in range(2):
            with self.assertRaises(GatewayError):
                gw.chat("m1", [])
        self.assertEqual(len(calls), 6)
        state = gw.breaker_state("m1")
        self.assertEqual((state["failures"], state["state"]), (3, "open"))
        with self.assertRaises(GatewayError) as ctx:
            gw.chat("m1", [])
        self.assertEqual(ctx.exception.code, "BREAKER_OPEN")
        self.assertEqual(len(calls), 6)  # no transport tried while open

    def test_chat_error_plus_empty_counts_once(self):
        gw = self.make_gw()
        seq = iter([GatewayError("PROVIDER_ERROR", "down"), ("", {})])

        def fake(model, messages, timeout, stream):
            item = next(seq)
            if isinstance(item, Exception):
                raise item
            return item

        gw._request_chat = fake  # noqa: SLF001
        with self.assertRaises(GatewayError) as ctx:
            gw.chat("m1", [])
        self.assertEqual(ctx.exception.code, "BAD_RESPONSE")
        self.assertEqual(gw.breaker_state("m1")["failures"], 1)

    def test_concurrent_failures_count_exactly(self):
        gw = self.make_gw()
        barrier = threading.Barrier(17)

        def worker():
            barrier.wait(timeout=10)
            gw._fail("m1")  # noqa: SLF001

        threads = [threading.Thread(target=worker) for _ in range(16)]
        for t in threads:
            t.start()
        barrier.wait(timeout=10)
        for t in threads:
            t.join(timeout=10)
        self.assertEqual(gw.breaker_state("m1")["failures"], 16)
        gw._succeed("m1")  # noqa: SLF001
        self.assertEqual(gw.breaker_state("m1")["failures"], 0)


FAKE_MCP_HARDENING = r'''
import json, os, sys
count_path = sys.argv[1] if len(sys.argv) > 1 else ""
def write(obj):
    sys.stdout.write(json.dumps(obj) + "\n"); sys.stdout.flush()
for line in sys.stdin:
    try:
        m = json.loads(line)
    except Exception:
        continue
    method = m.get("method")
    if method == "initialize":
        if count_path:
            with open(count_path, "a", encoding="utf-8") as f:
                f.write("spawn\n")
        write({"jsonrpc": "2.0", "id": m.get("id"),
               "result": {"protocolVersion": "2024-11-05", "capabilities": {}}})
    elif method == "tools/list":
        write({"jsonrpc": "2.0", "id": m.get("id"),
               "result": {"tools": [{"name": "echo", "description": "echo"}]}})
    elif method == "tools/call":
        args = (m.get("params") or {}).get("arguments") or {}
        if args.get("env_probe"):
            parts = []
            for key in ("KYOUDAI_TOKEN", "KYOUDAI_VAULT_PASSPHRASE",
                        "DEEPAICODE2API_API_KEY"):
                parts.append(key + "=" + ("present" if os.environ.get(key) else "absent"))
            parts.append("CONTROL=" + ("present" if os.environ.get("KYOUDAI_CONTROL_TEST") else "absent"))
            text = ",".join(parts)
        else:
            text = "echo:" + str(args.get("msg", ""))
        result = {"content": [{"type": "text", "text": text}]}
        if args.get("chaos"):
            write({"jsonrpc": "2.0", "method": "notifications/progress",
                   "params": {"note": "working"}})
            write({"jsonrpc": "2.0", "id": 999999,
                   "result": {"content": [{"type": "text", "text": "bogus"}]}})
        write({"jsonrpc": "2.0", "id": m.get("id"), "result": result})
'''


class TestMcpHardening(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.script = self.tmp / "fake_mcp.py"
        self.script.write_text(FAKE_MCP_HARDENING, encoding="utf-8")
        self.count = self.tmp / "spawns.txt"

    def make_gateway(self):
        gw = McpGateway(self.tmp / "state")
        self.addCleanup(gw.close_all)
        r = gw.register("fake", [sys.executable, str(self.script), str(self.count)])
        self.assertEqual(r["status"], "ok", r)
        return gw

    def test_concurrent_calls_ids_and_single_spawn(self):
        gw = self.make_gateway()
        results = {}
        errors = {}

        def worker(i):
            try:
                results[i] = gw.call("fake", "echo", {"msg": f"m{i}"})
            except Exception as e:  # noqa: BLE001
                errors[i] = e

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=20)
        self.assertEqual(errors, {})
        for i in range(8):
            self.assertEqual(results[i]["status"], "ok", results[i])
            self.assertEqual(results[i]["summary"], f"echo:m{i}")
        spawns = self.count.read_text(encoding="utf-8").splitlines() \
            if self.count.exists() else []
        self.assertEqual(spawns, ["spawn"])  # check-and-spawn raced safely

    def test_mismatched_and_notification_replies_discarded(self):
        gw = self.make_gateway()
        res = gw.call("fake", "echo", {"msg": "right", "chaos": True})
        self.assertEqual(res["status"], "ok", res)
        self.assertIn("echo:right", res["summary"])
        self.assertNotIn("bogus", res["summary"])

    def test_spawn_env_scrubs_secrets_keeps_control(self):
        env = {"KYOUDAI_TOKEN": "tok-value",
               "KYOUDAI_VAULT_PASSPHRASE": "pw-value",
               "DEEPAICODE2API_API_KEY": "key-value",
               "KYOUDAI_CONTROL_TEST": "present"}
        with mock.patch.dict(os.environ, env):
            gw = self.make_gateway()
            res = gw.call("fake", "echo", {"env_probe": True})
        self.assertEqual(res["status"], "ok", res)
        summary = res["summary"]
        for key in ("KYOUDAI_TOKEN", "KYOUDAI_VAULT_PASSPHRASE",
                    "DEEPAICODE2API_API_KEY"):
            self.assertIn(f"{key}=absent", summary)
            self.assertNotIn(env[key], summary)
        self.assertIn("CONTROL=present", summary)


FAKE_TEST_OK = {"ok": True, "latency_ms": 5, "endpoint": "http://x/v1/models",
                "models": ["m-alpha"], "count": 1, "error": None, "status": 200}


class FakeLedgerConn:
    def __init__(self):
        self.entries = []

    def append(self, kind, actor, summary, payload=None, **kw):
        self.entries.append((kind, actor, summary, payload))


def fake_conn_kernel(state, tasks_marker):
    gw = SimpleNamespace(base_url="http://127.0.0.1:20129/v1", api_key=None,
                         provider_name="Tagflow", models=["old-1"],
                         breakers={"x": {"failures": 2}})
    kernel = SimpleNamespace(
        base=Path(state), gateway=gw,
        config={"models": {"primary": "old-1", "base_url": gw.base_url}},
        ledger=FakeLedgerConn())
    if tasks_marker is not _MISSING:
        kernel.tasks = tasks_marker
    return kernel


class _Missing:
    pass


_MISSING = _Missing()


class TestApplyConnectionMidTaskGuard(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = self._tmp.name

    def save(self):
        os.environ.pop("KYOUDAI_VAULT_PASSPHRASE", None)
        with mock.patch.object(conns, "test_endpoint",
                               return_value=dict(FAKE_TEST_OK)):
            conns.save_connection(self.tmp, "deepai",
                                  "http://127.0.0.1:10087/v1", "sekrit-1234")

    def test_alive_task_refused_then_allowed_after_thread_exits(self):
        self.save()
        event = threading.Event()
        worker = threading.Thread(target=event.wait)
        worker.start()
        try:
            kernel = fake_conn_kernel(self.tmp, {"T1": {"thread": worker}})
            res = conns.apply_connection(kernel, "deepai")
            self.assertEqual(res, {"ok": False, "error": "tasks in flight"})
            self.assertEqual(kernel.gateway.base_url, "http://127.0.0.1:20129/v1")
            self.assertFalse(conns.list_connections(self.tmp)["connections"][0]["active"])
        finally:
            event.set()
            worker.join(timeout=10)
        res = conns.apply_connection(kernel, "deepai")
        self.assertTrue(res["ok"], res)
        self.assertTrue(conns.list_connections(self.tmp)["connections"][0]["active"])

    def test_kernel_without_tasks_and_dead_thread_still_activate(self):
        self.save()
        kernel = fake_conn_kernel(self.tmp, _MISSING)  # no .tasks attr at all
        self.assertFalse(hasattr(kernel, "tasks"))
        self.assertTrue(conns.apply_connection(kernel, "deepai")["ok"])

        done = threading.Thread(target=lambda: None)
        done.start()
        done.join(timeout=10)
        kernel2 = fake_conn_kernel(self.tmp, {"T1": {"thread": done}})
        self.assertTrue(conns.apply_connection(kernel2, "deepai")["ok"])

    def test_real_gateway_breakers_reset_under_lock(self):
        self.save()
        gw = TagflowGateway(base_url="http://127.0.0.1:20129/v1", api_key="k")
        gw._fail("m1")  # noqa: SLF001
        gw._fail("m1")  # noqa: SLF001
        kernel = fake_conn_kernel(self.tmp, _MISSING)
        kernel.gateway = gw
        self.assertTrue(conns.apply_connection(kernel, "deepai")["ok"])
        self.assertEqual(gw.breaker_state("m1")["failures"], 0)


def load_browser_server():
    path = Path(__file__).resolve().parent.parent / "browser" / "server.py"
    spec = importlib.util.spec_from_file_location("kyoudai_browser_hardening",
                                                  path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestBrowserPinnedFailClosed(unittest.TestCase):
    def setUp(self):
        self.mod = load_browser_server()
        self.mod.PIN_FAILURES.clear()
        self.mod.PIN_FALLBACKS.clear()

    def test_connect_failure_fails_closed_no_legacy_fallback(self):
        mod = self.mod
        self.assertFalse(hasattr(mod, "_legacy_fetch"))
        with mock.patch.object(mod, "_egress_guard", lambda url: None), \
                mock.patch.object(mod, "_resolve_public",
                                  return_value="93.184.216.34"), \
                mock.patch.object(mod.socket, "create_connection",
                                  side_effect=OSError("connect boom")):
            with self.assertRaises(RuntimeError):
                mod._pinned_fetch("https://example.com/path")
        self.assertEqual(mod.PIN_FALLBACKS, [])
        self.assertEqual(len(mod.PIN_FAILURES), 1)
        self.assertIn("connect boom", mod.PIN_FAILURES[0]["error"])

    def test_dns_pin_disabled_env_does_not_reenable_legacy(self):
        mod = self.mod
        with mock.patch.dict(os.environ, {"KYOUDAI_DNS_PIN": "0"}), \
                mock.patch.object(mod, "_egress_guard", lambda url: None), \
                mock.patch.object(mod, "_resolve_public",
                                  return_value="93.184.216.34"), \
                mock.patch.object(mod.socket, "create_connection",
                                  side_effect=OSError("connect boom")):
            with self.assertRaises(RuntimeError):
                mod._pinned_fetch("https://example.com/")
        self.assertEqual(mod.PIN_FALLBACKS, [])


if __name__ == "__main__":
    unittest.main()
