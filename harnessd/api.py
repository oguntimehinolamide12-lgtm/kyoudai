"""HTTP API + static UI serving. ThreadingHTTPServer (stdlib), SSE for
task events. Defaults are real: pilot defaults to tagflow everywhere;
fake exists only when explicitly requested (tests)."""
import hmac
import json
import os
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from .pilots import parse_fake_script_json  # noqa: F401  (kept for test imports)
from .terminal import TerminalManager, TerminalUnavailable

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_MAX_BODY_BYTES = 1024 * 1024  # 1 MiB cap on POST bodies


class _BodyError(Exception):
    """POST body was rejected; carries the HTTP status to return."""

    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def _hostname_from_host_header(value):
    if not value:
        return ""
    try:
        return (urlparse("//" + str(value).strip()).hostname or "").lower()
    except ValueError:
        return ""


def _loopback_host_ok(value):
    """Host header (any port) naming a loopback host — DNS-rebinding guard."""
    return _hostname_from_host_header(value) in _LOOPBACK_HOSTS


def _loopback_origin(origin):
    """Return `origin` iff it is a loopback http origin, else None."""
    if not origin:
        return None
    origin = str(origin).strip()
    try:
        parsed = urlparse(origin)
        _port = parsed.port  # raises ValueError on a malformed port
    except ValueError:
        return None
    if parsed.scheme != "http":
        return None
    if (parsed.hostname or "").lower() not in _LOOPBACK_HOSTS:
        return None
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return None
    if parsed.path not in ("", "/"):
        return None
    return origin


def _safe_int(value, default, lo=0, hi=100000):
    """Parse an int query param, clamped to [lo, hi] (never negative-
    unlimited, never unbounded)."""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def list_files(root, rel=""):
    """Directory listing confined to `root` (IDE explorer).

    Returns {path, entries:[{name,type,size}]} measured from disk.
    Raises ValueError on escapes / non-directories. Read-only."""
    root = Path(root).resolve()
    target = (root / rel).resolve() if rel else root
    if target != root and root not in target.parents:
        raise ValueError("path escapes workspace root")
    if not target.is_dir():
        raise ValueError("not a directory")
    entries = []
    for p in sorted(target.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
        if p.name == "__pycache__":
            continue
        try:
            entries.append({"name": p.name,
                            "type": "dir" if p.is_dir() else "file",
                            "size": p.stat().st_size if p.is_file() else None})
        except OSError:
            continue
    rel_out = str(target.relative_to(root)) if target != root else "."
    return {"path": rel_out, "entries": entries}


class ApiServer:
    def __init__(self, kernel, host="127.0.0.1", port=17841, ui_dir=None):
        self.kernel = kernel
        self.ui_dir = Path(ui_dir) if ui_dir else None
        self.token = os.environ.get("KYOUDAI_TOKEN", "")
        self.token_source = "env" if self.token else None
        if not self.token:
            if os.environ.get("KYOUDAI_ALLOW_TOKENLESS", "").strip().lower() \
                    in ("1", "true", "yes"):
                print("WARNING: KYOUDAI_ALLOW_TOKENLESS=1; /api/* is unauthenticated "
                      "(explicit loopback-dev mode). Unset it to require "
                      "X-Kyoudai-Token / Authorization: Bearer.",
                      flush=True)
            else:
                # Sealed by default: persistent per-install token in the
                # state dir (0600). The UI's daemon-token field takes
                # the value from <state>/api.token; drive-by web pages
                # and stray local processes no longer get operator API.
                try:
                    _state = Path(getattr(kernel, "base", Path.cwd()))
                    _tpath = _state / "api.token"
                    _state.mkdir(parents=True, exist_ok=True)
                    if _tpath.is_file():
                        self.token = _tpath.read_text(encoding="utf-8").strip()
                    if not self.token:
                        import secrets as _secrets
                        self.token = _secrets.token_hex(32)
                        _fd = os.open(_tpath, os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
                        try:
                            os.write(_fd, (self.token + "\n").encode("utf-8"))
                        finally:
                            os.close(_fd)
                    else:
                        try:
                            os.chmod(_tpath, 0o600)
                        except OSError:
                            pass
                    self.token_source = "file"
                    print(f"[kyoudai] API token required (source: {_tpath}); "
                          "paste it into the UI daemon-token field or send "
                          "X-Kyoudai-Token. KYOUDAI_ALLOW_TOKENLESS=1 restores "
                          "tokenless loopback-dev mode.", flush=True)
                except Exception as _te:  # noqa: BLE001 - never silently tokenless
                    print(f"WARNING: could not load/create API token ({_te!r}); "
                          "falling back to UNAUTHENTICATED loopback-dev mode. "
                          "Set KYOUDAI_TOKEN explicitly.", flush=True)
                    self.token = ""
                    self.token_source = None
        _base = Path(getattr(kernel, "base", Path.cwd()))
        _allowed = _base.parent.parent.resolve()
        if str(_allowed) == "/":
            _allowed = _base.parent.resolve()
        self.terminals = TerminalManager(_allowed, default_cwd=_base.parent.resolve())
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):  # quiet
                pass

            def _json(self, code, obj):
                body = json.dumps(obj, default=str).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                origin = _loopback_origin(self.headers.get("Origin"))
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Vary", "Origin")
                self.end_headers()
                self.wfile.write(body)

            def _auth_ok(self):
                if not outer.token:
                    return True
                given = self.headers.get("X-Kyoudai-Token") or ""
                if not given:
                    auth = self.headers.get("Authorization") or ""
                    given = auth[7:].strip() if auth.lower().startswith("bearer ") else auth.strip()
                return hmac.compare_digest(
                    str(given).encode("utf-8"), str(outer.token).encode("utf-8"))

            def _host_ok(self):
                return _loopback_host_ok(self.headers.get("Host"))

            def _api_gate(self, path):
                """Host check, then auth, for /api/* (healthz/static stay public).
                Sends the error response and returns False on rejection."""
                if path != "/api" and not path.startswith("/api/"):
                    return True
                if not self._host_ok():
                    self._json(403, {"error": {"code": "BAD_HOST",
                                                "message": "Host header must be loopback"}})
                    return False
                if path.startswith("/api/triggers/webhook/"):
                    return True  # HMAC signature is the credential for ingress
                if not self._auth_ok():
                    self._json(401, {"error": {"code": "UNAUTHORIZED", "message": "bad token"}})
                    return False
                return True

            def _body(self):
                if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                    raise _BodyError(400, "BAD_REQUEST",
                                     "chunked transfer encoding not supported; "
                                     "send Content-Length")
                raw_len = self.headers.get("Content-Length")
                if raw_len is None or str(raw_len).strip() == "":
                    n = 0
                else:
                    try:
                        n = int(str(raw_len).strip())
                    except (TypeError, ValueError):
                        raise _BodyError(400, "BAD_REQUEST",
                                         "invalid Content-Length") from None
                if n < 0:
                    raise _BodyError(400, "BAD_REQUEST", "invalid Content-Length")
                if n > _MAX_BODY_BYTES:
                    raise _BodyError(413, "PAYLOAD_TOO_LARGE",
                                     "request body too large")
                if not n:
                    return {}
                main_type = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
                if outer.token and main_type != "application/json":
                    raise _BodyError(415, "UNSUPPORTED_MEDIA_TYPE",
                                     "Content-Type must be application/json")
                raw = self.rfile.read(n)
                if len(raw) < n:
                    raise _BodyError(400, "BAD_REQUEST", "incomplete request body")
                try:
                    text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    raise _BodyError(400, "BAD_REQUEST", "malformed JSON body") from None
                if not text.strip():
                    return {}
                try:
                    obj = json.loads(text)
                except ValueError:
                    raise _BodyError(400, "BAD_REQUEST", "malformed JSON body") from None
                if not isinstance(obj, dict):
                    raise _BodyError(400, "BAD_REQUEST", "JSON object expected")
                return obj

            def do_OPTIONS(self):
                u = urlparse(self.path)
                path = u.path
                if (path == "/api" or path.startswith("/api/")) and not self._host_ok():
                    return self._json(403, {"error": {"code": "BAD_HOST",
                                                       "message": "Host header must be loopback"}})
                self.send_response(204)
                origin = _loopback_origin(self.headers.get("Origin"))
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Vary", "Origin")
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers",
                                 "Content-Type, X-Kyoudai-Token, Authorization")
                self.send_header("Content-Length", "0")
                self.end_headers()

            def do_GET(self):
                try:
                    self._do_GET_inner()
                except Exception:  # noqa: BLE001 - never drop the connection silently
                    import traceback as _tb
                    _tb.print_exc()
                    try:
                        self._json(500, {"error": {"code": "INTERNAL_ERROR",
                                                   "message": "internal error"}})
                    except Exception:  # noqa: BLE001 - headers may already be sent
                        pass

            def _do_GET_inner(self):
                u = urlparse(self.path)
                path = u.path
                k = outer.kernel
                if not self._api_gate(path):
                    return
                if path == "/healthz":
                    try:
                        models = k.gateway.list_models()
                        proxy = {"reachable": True, "models": models}
                    except Exception as e:  # noqa: BLE001
                        proxy = {"reachable": False, "models": [], "error": str(e)}
                    return self._json(200, {"ok": True, "version": "0.1.0",
                                            "proxy": proxy, "sandbox": "tier1-bwrap"})
                if path == "/api/doctor":
                    snap = k.gateway.doctor()
                    try:
                        from .doctor import run_doctor
                        dv = run_doctor(k)
                        snap.update(dv)
                        snap["providers"] = k.gateway.doctor()["providers"]
                    except Exception as e:  # noqa: BLE001 - Doctor reports, never raises
                        snap["doctor_v2_error"] = type(e).__name__
                    try:
                        with k.lock:
                            k.ledger.conn.execute(
                                "INSERT INTO doctor_snapshots(ts_ms,json) VALUES(?,?)",
                                (snap["checked_at_ms"], json.dumps(snap, default=str)))
                    except Exception:  # noqa: BLE001
                        pass
                    return self._json(200, snap)
                if path == "/api/ledger":
                    q = parse_qs(u.query)
                    entries = k.ledger.entries(
                        task_id=(q.get("task_id") or [None])[0],
                        limit=_safe_int((q.get("limit") or ["50"])[0], 50, lo=1, hi=1000))
                    return self._json(200, {"entries": entries})
                if path == "/api/ledger/verify":
                    okv, checked, broken, head = k.ledger.verify()
                    return self._json(200 if okv else 409,
                                      {"ok": okv, "checked": checked, "broken_at": broken,
                                       "head_hash": head})
                if path == "/api/benchmarks":
                    return self._json(200, k.benchmarks())
                if path == "/api/notifications":
                    q = parse_qs(u.query)
                    lim = _safe_int((q.get("limit") or ["50"])[0], 50, lo=1, hi=500)
                    return self._json(200, {"notifications": k.notifications(limit=lim)})
                if path == "/api/skills":
                    return self._json(200, {"skills": self._skills_list()})
                if path == "/api/memory":
                    q = parse_qs(u.query)
                    query = (q.get("q") or [""])[0]
                    kk = _safe_int((q.get("k") or ["5"])[0], 5, lo=1, hi=50)
                    recs = k.memory.recall(query, k=kk) if query else k.memory.all()[-20:]
                    return self._json(200, {"records": recs})
                if path == "/api/memory/mine":
                    return self._json(200, k.memory.mine())
                if path == "/api/skills/drafts":
                    if k.forge is None:
                        return self._json(503, {"error": {"code": "FORGE_UNAVAILABLE"}})
                    return self._json(200, {"drafts": k.forge.list_drafts()})
                if path == "/api/mcp/servers":
                    if k.mcp is None:
                        return self._json(503, {"error": {"code": "MCP_UNAVAILABLE"}})
                    return self._json(200, {"servers": k.mcp.list_servers(),
                                            "tools": k.mcp.list_all_tools()})
                if path == "/api/desktop/observe":
                    from . import desktop as _desktop
                    return self._json(200, _desktop.observe())
                if path == "/api/desktop/adapters":
                    from . import desktop as _desktop
                    return self._json(200, {"adapters": _desktop.probe_adapters()})
                if path == "/api/phone/probe":
                    from . import phone as _phone
                    return self._json(200, _phone.probe())
                if path == "/api/providers/offline":
                    from . import providers as _providers
                    roster = (k.config.get("providers", {}) or {}).get("offline") or \
                        _providers.default_offline_providers()
                    return self._json(200, {"providers": _providers.probe_offline(roster)})
                if path == "/api/models":
                    # UI model picker source: primary first, then the
                    # configured chain, then EVERY remaining routed
                    # model from connections added in Settings (all
                    # catalogs), deduped, each with its route host.
                    _mcfg = (getattr(k, "config", {}) or {}).get("models", {}) or {}
                    _chain = []
                    for _cand in ([_mcfg.get("primary")]
                                  + list(_mcfg.get("extra_fallbacks") or [])
                                  + list(_mcfg.get("fallback") or [])):
                        if _cand and _cand not in _chain:
                            _chain.append(_cand)
                    _routable = set()
                    try:
                        _routable.update((getattr(k.gateway, "routes", {}) or {}).keys())
                    except Exception:  # noqa: BLE001
                        pass
                    try:
                        _routable.update(getattr(k.gateway, "models", []) or [])
                    except Exception:  # noqa: BLE001
                        pass
                    _ordered = [m for m in _chain
                                if not _routable or m in _routable]
                    for _mid in sorted(_routable):
                        if _mid not in _ordered:
                            _ordered.append(_mid)
                    _out_models = []
                    for _mid in _ordered:
                        _route = ""
                        try:
                            _route = k.gateway._route_for(_mid)[0]
                        except Exception:  # noqa: BLE001
                            _route = ""
                        _out_models.append({"id": _mid, "route": _route})
                    return self._json(200, {"primary": _mcfg.get("primary"),
                                             "models": _out_models})
                if path == "/api/providers/connections":
                    from . import connections as _conns
                    return self._json(200, _conns.list_connections(k.base))
                if path == "/api/voice/probe":
                    from . import voice as _voice
                    return self._json(200, _voice.probe())
                if path == "/api/dap/probe":
                    from . import dap as _dap
                    return self._json(200, {**_dap.probe(), "session": _dap.session_status()})
                if path == "/api/vault/status":
                    from .vault import get_configured_passphrase, keyring_status
                    return self._json(200, {
                        "env_configured": bool(get_configured_passphrase()),
                        "keyring": keyring_status()})
                if path == "/api/flaky":
                    q = parse_qs(u.query)
                    wsx = (q.get("workspace") or [""])[0]
                    if not wsx:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": "workspace required"}})
                    return self._json(200, k.flaky_report(wsx))
                if path.startswith("/api/meeting/ab/"):
                    abid = path.split("/")[4]
                    rec = k.ab_reports.get(abid)
                    if not rec:
                        return self._json(404, {"error": {"code": "NOT_FOUND", "message": "ab run"}})
                    return self._json(200, rec)
                if path.startswith("/api/meeting/"):
                    mid = path.split("/")[3]
                    rec = k.meetings.get(mid)
                    if not rec:
                        return self._json(404, {"error": {"code": "NOT_FOUND", "message": "meeting"}})
                    return self._json(200, rec)
                if path.startswith("/api/kazoku/"):
                    kid = path.split("/")[3]
                    st = k.kazoku_status(kid)
                    return self._json(404 if st.get("error") else 200, st)
                if path == "/api/dex":
                    return self._json(200, {"dex": list(k.dex.values())})
                if path == "/api/marketplace/search":
                    mkt = getattr(k, "market", None)
                    if mkt is None:
                        return self._json(503, {"error": {"code": "MARKETPLACE_UNAVAILABLE"}})
                    q = parse_qs(u.query)
                    query = (q.get("q") or [""])[0]
                    kind = (q.get("kind") or ["skill"])[0]
                    category = (q.get("category") or [""])[0]
                    lim = _safe_int((q.get("limit") or ["20"])[0], 20)
                    if category:
                        res = mkt.search_by_category(category, kind=kind, limit=lim)
                    else:
                        res = mkt.search(query, kind=kind, limit=lim)
                    return self._json(200 if res.get("ok") else 502, res)
                if path == "/api/marketplace/candidates":
                    mkt = getattr(k, "market", None)
                    if mkt is None:
                        return self._json(503, {"error": {"code": "MARKETPLACE_UNAVAILABLE"}})
                    return self._json(200, {"candidates": mkt.list_candidates()})
                if path == "/api/marketplace/quarantine":
                    mkt = getattr(k, "market", None)
                    if mkt is None:
                        return self._json(503, {"error": {"code": "MARKETPLACE_UNAVAILABLE"}})
                    return self._json(200, {"quarantine": mkt.list_quarantine()})
                if path == "/api/triggers":
                    reg = getattr(k, "triggers", None)
                    if reg is None:
                        return self._json(503, {"error": {"code": "TRIGGERS_UNAVAILABLE"}})
                    # Never disclose the webhook capability token in listings.
                    safe = []
                    for t in reg.list():
                        t = dict(t)
                        tok = t.pop("path_token", "") or ""
                        t["path_token_hint"] = ("…" + tok[-4:]) if tok else None
                        safe.append(t)
                    return self._json(200, {"triggers": safe})
                if path == "/api/connectors":
                    reg = getattr(k, "connectors", None)
                    if reg is None:
                        return self._json(503, {"error": {"code": "CONNECTORS_UNAVAILABLE"}})
                    return self._json(200, {"connectors": reg.list_packs()})
                if path == "/api/campaigns":
                    store = getattr(k, "campaigns", None)
                    if store is None:
                        return self._json(503, {"error": {"code": "CAMPAIGNS_UNAVAILABLE"}})
                    return self._json(200, {"campaigns": store.list()})
                if path.startswith("/api/campaigns/"):
                    store = getattr(k, "campaigns", None)
                    if store is None:
                        return self._json(503, {"error": {"code": "CAMPAIGNS_UNAVAILABLE"}})
                    cid = path.split("/")[3]
                    camp = store.get(cid)
                    if camp is None:
                        return self._json(404, {"error": {"code": "NOT_FOUND", "message": "campaign"}})
                    return self._json(200, {"campaign": camp})
                if path == "/api/cua/probe":
                    cua = getattr(k, "cua", None)
                    if cua is None:
                        return self._json(503, {"error": {"code": "CUA_UNAVAILABLE"}})
                    return self._json(200, cua.probe())
                if path == "/api/cua/windows":
                    cua = getattr(k, "cua", None)
                    if cua is None:
                        return self._json(503, {"error": {"code": "CUA_UNAVAILABLE"}})
                    return self._json(200, cua.list_windows())
                if path == "/api/selfupdate/active":
                    su = getattr(k, "selfupdate", None)
                    if su is None:
                        return self._json(503, {"error": {"code": "SELFUPDATE_UNAVAILABLE"}})
                    return self._json(200, {"active": su.active(), "history": su.history()})
                if path == "/api/selfupdate/drafts":
                    su = getattr(k, "selfupdate", None)
                    if su is None:
                        return self._json(503, {"error": {"code": "SELFUPDATE_UNAVAILABLE"}})
                    return self._json(200, {"drafts": su.list_drafts()})
                if path == "/api/semantic":
                    from .semantic import SemanticIndex as _SemanticIndex
                    q = parse_qs(u.query)
                    query = (q.get("q") or [""])[0]
                    rel = (q.get("root") or ["."])[0]
                    try:
                        lim = int((q.get("limit") or ["10"])[0])
                    except ValueError:
                        lim = 10
                    root = k.base.parent
                    target = (root / rel).resolve()
                    if target != root and root not in target.parents:
                        return self._json(403, {"error": {"code": "BAD_PATH",
                                                           "message": "root escapes workspace"}})
                    idx = _SemanticIndex(str(target), max_files=200).build()
                    results = idx.search_abstain(query, limit=max(1, min(lim, 50)))
                    return self._json(200, {"results": results, "stats": idx.stats(),
                                           "abstained": not results})
                if path == "/api/analytics":
                    from .analytics import summarize as _summarize
                    with k.lock:
                        rows = k.ledger.conn.execute(
                            "SELECT kind, ts_ms, payload_json, model, summary, task_id "
                            "FROM ledger_entries ORDER BY seq DESC LIMIT 5000").fetchall()
                    entries = []
                    for r in rows:
                        try:
                            payload = json.loads(r["payload_json"]) if r["payload_json"] else {}
                        except Exception:  # noqa: BLE001
                            payload = {}
                        entries.append({"kind": r["kind"], "ts_ms": r["ts_ms"],
                                        "payload": payload, "model": r["model"],
                                        "summary": r["summary"], "task_id": r["task_id"]})
                    # Step latencies live in the steps table, not ledger
                    # payloads — merge them as step-shaped entries so the
                    # latency section reflects reality.
                    try:
                        with k.lock:
                            srows = k.ledger.conn.execute(
                                "SELECT latency_ms, ts_ms FROM steps "
                                "WHERE latency_ms > 0 ORDER BY ts_ms DESC LIMIT 5000").fetchall()
                        for sr in srows:
                            entries.append({"kind": "step", "ts_ms": sr["ts_ms"],
                                            "payload": {}, "latency_ms": sr["latency_ms"]})
                    except Exception:  # noqa: BLE001 - ledger-only fallback stays honest
                        pass
                    return self._json(200, _summarize(entries))
                if path == "/api/attachments":
                    store = getattr(k, "attachments", None)
                    if store is None:
                        return self._json(503, {"error": {"code": "ATTACHMENTS_UNAVAILABLE"}})
                    return self._json(200, {"attachments": store.list()})
                if path == "/api/ichi":
                    ichi = getattr(k, "ichi", None)
                    if ichi is None:
                        return self._json(503, {"error": {"code": "ICHI_UNAVAILABLE"}})
                    return self._json(200, {"entries": ichi.list_entries(), "stats": ichi.stats(),
                                           "custody": ichi.custody()})
                if path == "/api/atlas":
                    ichi = getattr(k, "ichi", None)
                    if ichi is None:
                        return self._json(503, {"error": {"code": "ICHI_UNAVAILABLE"}})
                    from .atlas import atlas_summary, build_atlas
                    repo_graphs = None
                    if (parse_qs(u.query).get("repo") or ["0"])[0] in ("1", "true"):
                        try:
                            from . import intel as _intel
                            root = k.base.parent
                            repo_graphs = [_intel.symbol_graph(root),
                                           _intel.call_graph(root)]
                        except Exception as e:  # noqa: BLE001 - atlas still serves memory graph
                            repo_graphs = None
                            return self._json(200, {**build_atlas(ichi),
                                                     "repo_error": str(e)})
                    atlas = build_atlas(ichi, repo_graphs=repo_graphs)
                    return self._json(200, {**atlas, "summary": atlas_summary(atlas)})
                if path == "/api/files":
                    rel = (parse_qs(u.query).get("path") or [""])[0]
                    try:
                        return self._json(200, list_files(k.base.parent, rel))
                    except ValueError as e:
                        code = 403 if "escapes" in str(e) else 404
                        return self._json(code, {"error": {"code": "BAD_PATH", "message": str(e)}})
                if path == "/api/terminal/agents":
                    return self._json(200, {"agents": outer.terminals.agents()})
                if path == "/api/terminal/sessions":
                    return self._json(200, {"sessions": outer.terminals.list_sessions()})
                if path.startswith("/api/terminal/sessions/"):
                    sid = path.split("/")[4] if len(path.split("/")) > 4 else ""
                    _cur = (parse_qs(u.query).get("cursor") or ["0"])[0]
                    try:
                        return self._json(200, outer.terminals.get_output(sid, _cur))
                    except KeyError:
                        return self._json(404, {"error": {"code": "NOT_FOUND",
                                                           "message": "terminal session"}})
                    except ValueError as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                           "message": str(e)}})
                if path == "/api/jobs":
                    return self._json(200, {"jobs": list(k.jobs.values())})
                if path == "/api/backup/verify":
                    q = parse_qs(u.query)
                    bpath = (q.get("path") or [""])[0]
                    if not bpath:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": "path required"}})
                    return self._json(200, k.verify_backup(bpath))
                if path == "/api/tasks":
                    q = parse_qs(u.query)
                    lim = _safe_int((q.get("limit") or ["10"])[0], 10)
                    return self._json(200, {"tasks": k.list_tasks(limit=lim)})
                if path.startswith("/api/tasks/") and path.endswith("/events"):
                    tid = path.split("/")[3]
                    after = _safe_int((parse_qs(u.query).get("after") or ["0"])[0], 0)
                    if after < 0:
                        after = 0
                    return self._sse(tid, after)
                if path.startswith("/api/tasks/") and "/diffs" in path:
                    tid = path.split("/")[3]
                    d = k.diffs(tid)
                    if d is None:
                        return self._json(404, {"error": {"code": "NOT_FOUND", "message": "task"}})
                    return self._json(200, d)
                if path.startswith("/api/tasks/"):
                    tid = path.split("/")[3]
                    task = k.get_task(tid)
                    if not task:
                        return self._json(404, {"error": {"code": "NOT_FOUND", "message": "task"}})
                    return self._json(200, task)
                # Tinsel IDE (static scaffold under <repo>/ide/)
                if path == "/ide" or path.startswith("/ide/"):
                    ide_dir = (Path(__file__).resolve().parent.parent / "ide").resolve()
                    rel = "index.html" if path in ("/ide", "/ide/") else path[len("/ide/"):]
                    f = (ide_dir / rel).resolve()
                    if ide_dir in f.parents and f.is_file() and f.suffix in (".html", ".js", ".css"):
                        data = f.read_bytes()
                        self.send_response(200)
                        self.send_header("Content-Type",
                                         "text/html" if f.suffix == ".html" else
                                         "application/javascript" if f.suffix == ".js" else "text/css")
                        self.send_header("Content-Length", str(len(data)))
                        self.send_header("Cache-Control", "no-cache")
                        self.end_headers()
                        self.wfile.write(data)
                        return
                    return self._json(404, {"error": {"code": "NOT_FOUND", "message": path}})
                # static UI
                if outer.ui_dir:
                    rel = "index.html" if path in ("/", "/index.html") else path.lstrip("/")
                    ui_root = outer.ui_dir.resolve()
                    f = (ui_root / rel).resolve()
                    if ui_root in f.parents and f.is_file() and f.suffix in (".html", ".js", ".css"):
                        data = f.read_bytes()
                        # Auto-wire the UI token: a fresh browser profile
                        # has no kyoudai-token in localStorage and every
                        # /api/* call 401s ("one api error" on every
                        # task). Inject the daemon token into the served
                        # page for loopback-Host, same-origin navigations
                        # only — cross-origin drive-by pages cannot read
                        # the response (SOP) and get no injection.
                        if rel == "index.html" and outer.token and self._host_ok():
                            _origin = self.headers.get("Origin")
                            if not _origin or _loopback_origin(_origin):
                                try:
                                    _html = data.decode("utf-8", "replace")
                                    _inject = ("<script>try{localStorage.setItem("
                                               "'kyoudai-token'," + json.dumps(outer.token)
                                               + ")}catch(e){}</script>")
                                    if "</head>" in _html:
                                        _html = _html.replace("</head>", _inject + "</head>", 1)
                                    else:
                                        _html = _inject + _html
                                    data = _html.encode("utf-8")
                                except Exception:  # noqa: BLE001
                                    pass
                        self.send_response(200)
                        self.send_header("Content-Type",
                                         "text/html" if f.suffix == ".html" else
                                         "application/javascript" if f.suffix == ".js" else "text/css")
                        self.send_header("Content-Length", str(len(data)))
                        self.send_header("Cache-Control", "no-cache")
                        self.end_headers()
                        self.wfile.write(data)
                        return
                return self._json(404, {"error": {"code": "NOT_FOUND", "message": path}})

            def _skills_list(self):
                roots = [Path(os.environ.get("KYOUDAI_SKILLS_DIR", ""))] if os.environ.get("KYOUDAI_SKILLS_DIR") else []
                roots += [outer.kernel.base / "skills",
                          Path.home() / ".config" / "opencode" / "skills",
                          Path(__file__).resolve().parent.parent / ".claude" / "skills"]
                out, seen = [], set()
                for root in roots:
                    if not root.is_dir():
                        continue
                    for d in sorted(root.iterdir()):
                        if d.is_dir() and (d / "SKILL.md").exists() and d.name not in seen:
                            seen.add(d.name)
                            out.append({"id": d.name, "name": d.name, "description": None,
                                        "tags": [], "telemetry": None})
                return out

            def _confine_cwd(self, raw):
                """Resolve a caller cwd under the workspace root (403-class
                None on escape) — git/gh must never run in arbitrary dirs."""
                root = outer.kernel.base.parent.resolve()
                target = (root / str(raw or ".")).resolve() \
                    if not str(raw or "").startswith("/") else Path(str(raw)).resolve()
                if target != root and root not in target.parents:
                    return None
                return str(target)

            def _webhook(self, path, k):
                """Raw-body webhook ingress: HMAC verified by the registry,
                idempotent deliveries, then a normal task is created."""
                triggers = getattr(k, "triggers", None)
                if triggers is None:
                    return self._json(503, {"error": {"code": "TRIGGERS_UNAVAILABLE"}})
                token = path.rsplit("/", 1)[-1]
                if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
                    return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                       "message": "chunked encoding not supported"}})
                try:
                    n = int(self.headers.get("Content-Length") or 0)
                except ValueError:
                    return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                       "message": "invalid Content-Length"}})
                if n < 0:
                    return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                       "message": "invalid Content-Length"}})
                if n > _MAX_BODY_BYTES:
                    return self._json(413, {"error": {"code": "PAYLOAD_TOO_LARGE"}})
                raw = self.rfile.read(n) if n else b""
                result = triggers.handle_webhook(token, raw, dict(self.headers.items()))
                if not result.get("ok"):
                    code = {"NOT_FOUND": 404, "BAD_SIGNATURE": 403,
                            "SECRET_UNAVAILABLE": 503, "DISABLED": 403}.get(
                                str(result.get("error")), 400)
                    return self._json(code, {"error": {"code": result.get("error"),
                                                        "message": "webhook rejected"}})
                if result.get("duplicate"):
                    return self._json(200, {"duplicate": True, "trigger_id": result.get("trigger_id")})
                goal = result.get("goal") or result.get("task_goal") or ""
                try:
                    tid = k.create_task(goal, ".", pilot="tagflow")
                except Exception:  # noqa: BLE001
                    # Delivery was recorded before task creation; un-record
                    # it so the sender's retry can actually fire.
                    try:
                        triggers.forget_delivery(result.get("trigger_id"),
                                                 result.get("delivery_id"))
                    except Exception:  # noqa: BLE001
                        pass
                    return self._json(500, {"error": {"code": "TASK_CREATE_FAILED",
                                                       "message": "internal error"}})
                return self._json(201, {"task_id": tid, "trigger_id": result.get("trigger_id")})

            def _marketplace(self, path, body):
                k = outer.kernel
                mkt = getattr(k, "market", None)
                if mkt is None:
                    return self._json(503, {"error": {"code": "MARKETPLACE_UNAVAILABLE",
                                                       "message": "marketplace module failed to load"}})
                action = path.rsplit("/", 1)[-1]
                if action == "pin":
                    res = mkt.pin_candidate(str(body.get("full_name", "")),
                                            str(body.get("skill_path") or "SKILL.md"))
                    if res.get("ok", True):
                        k.ledger.append("marketplace.pinned", "kernel",
                                         str(res.get("full_name", ""))[:200],
                                         {"sha": res.get("sha"), "id": res.get("id")})
                    return self._json(200 if res.get("ok", True) else 502, res)
                if action == "quarantine":
                    res = mkt.quarantine(str(body.get("candidate_id", "") or body.get("id", "")))
                    if res.get("ok", True):
                        k.ledger.append("marketplace.quarantined", "kernel",
                                         str(res.get("full_name", ""))[:200],
                                         {"id": res.get("id") or res.get("candidate_id")})
                    return self._json(200 if res.get("ok", True) else 502, res)
                if action == "scan":
                    res = mkt.scan(str(body.get("quarantine_id", "") or body.get("id", "")))
                    return self._json(200 if not res.get("error") else 404, res)
                if action == "eval":
                    res = mkt.shadow_eval(str(body.get("quarantine_id", "") or body.get("id", "")))
                    return self._json(200 if not res.get("error") else 404, res)
                if action == "promote":
                    res = mkt.promote(str(body.get("quarantine_id", "") or body.get("id", "")),
                                       approve=body.get("approve") is True)
                    if res.get("ok"):
                        k.ledger.append("marketplace.promoted", "kernel",
                                         str(res.get("id", ""))[:200], {"path": res.get("path")})
                    return self._json(200 if res.get("ok") else 409, res)
                return self._json(404, {"error": {"code": "NOT_FOUND", "message": path}})

            def _sse(self, tid, after):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.end_headers()
                idx = after
                deadline = time.time() + 25
                try:
                    while time.time() < deadline:
                        evs = outer.kernel.events_since(tid, idx)
                        for ev in evs:
                            idx += 1
                            self.wfile.write(f"data: {json.dumps(ev, default=str)}\n\n".encode())
                            self.wfile.flush()
                        if evs:
                            continue
                        self.wfile.write(b": heartbeat\n\n")
                        self.wfile.flush()
                        time.sleep(1)
                except (BrokenPipeError, ConnectionResetError):
                    pass

            def do_POST(self):
                try:
                    self._do_POST_inner()
                except Exception:  # noqa: BLE001 - never drop the connection silently
                    import traceback as _tb
                    _tb.print_exc()
                    try:
                        self._json(500, {"error": {"code": "INTERNAL_ERROR",
                                                   "message": "internal error"}})
                    except Exception:  # noqa: BLE001
                        pass

            def _do_POST_inner(self):
                u = urlparse(self.path)
                path = u.path
                k = outer.kernel
                if not self._api_gate(path):
                    return
                if path.startswith("/api/triggers/webhook/"):
                    return self._webhook(path, k)
                try:
                    body = self._body()
                except _BodyError as e:
                    return self._json(e.status, {"error": {"code": e.code,
                                                             "message": e.message}})
                if path == "/api/tasks":
                    if not str(body.get("goal", "")).strip():
                        return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                           "message": "goal is required"}})
                    try:
                        fake_script = None
                        if body.get("fake_script") is not None:
                            raw = body["fake_script"]
                            fake_script = parse_fake_script_json(raw) if isinstance(raw, str) else raw
                        tid = k.create_task(
                            goal=body.get("goal", ""),
                            # Accept both "workspace_dir" (UI) and
                            # "workspace" (API/curl natural spelling);
                            # silently defaulting to "." here once sent
                            # a whole bench round into the wrong tree.
                            workspace_dir=body.get("workspace_dir")
                            or body.get("workspace") or ".",
                            pilot=body.get("pilot", "tagflow"),
                            model=body.get("model"),
                            fake_script=fake_script,
                            in_place=bool(body.get("in_place", False)),
                            grant_tier=body.get("grant_tier"),
                            budget_tokens=body.get("budget_tokens"),
                            privacy=bool(body.get("privacy", False)),
                            mode=body.get("mode"), effort=body.get("effort"))
                        _title = ""
                        try:
                            _title = (k.get_task(tid) or {}).get("title", "")
                        except Exception:  # noqa: BLE001
                            _title = ""
                        return self._json(201, {"task_id": tid, "status": "queued",
                                                 "title": _title})
                    except ValueError as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                if path in ("/api/vault/set", "/api/vault/get", "/api/vault/delete"):
                    from .vault import get_configured_passphrase as _gcp2
                    pw = _gcp2() or ""
                    if not pw:
                        return self._json(503, {"error": {"code": "VAULT_NOT_CONFIGURED",
                                                          "message": "set KYOUDAI_VAULT_PASSPHRASE"}})
                    from .vault import SecretsVault, VaultAuthError
                    vault = SecretsVault(k.base / "vault.json", pw)
                    try:
                        if path.endswith("/set"):
                            vault.set(str(body.get("name", "")), str(body.get("value", "")))
                            return self._json(200, {"ok": True})
                        if path.endswith("/delete"):
                            return self._json(200, {"ok": vault.delete(str(body.get("name", "")))})
                        return self._json(200, {"value": vault.get(str(body.get("name", "")))})
                    except VaultAuthError as e:
                        return self._json(401, {"error": {"code": "VAULT_AUTH", "message": str(e)}})
                if path == "/api/vault/keyring/store":
                    from .vault import store_passphrase_in_keyring, keyring_status
                    if not keyring_status()["secret_tool"]:
                        return self._json(503, {"error": {"code": "VAULT_NO_KEYRING",
                                                          "message": "secret-tool not available"}})
                    okv = store_passphrase_in_keyring(str(body.get("passphrase", "")))
                    return self._json(200 if okv else 500, {"stored": okv})
                if path == "/api/providers/native-probe":
                    _probe_model = str(body.get("model")
                                       or (k.config.get("models", {}) or {}).get("primary", ""))
                    # Allowlist: only configured/routed models may be
                    # probed (arbitrary names would be forwarded to the
                    # primary provider as unaccounted spend).
                    _allowed_probe = set(getattr(k.gateway, "models", []) or [])
                    _allowed_probe.update((getattr(k.gateway, "routes", {}) or {}).keys())
                    _mcfg = k.config.get("models", {}) or {}
                    for _lst in (_mcfg.get("fallback"), _mcfg.get("extra_fallbacks")):
                        _allowed_probe.update(_lst or [])
                    if _mcfg.get("primary"):
                        _allowed_probe.add(_mcfg["primary"])
                    _jmodel = (k.config.get("judge", {}) or {}).get("model")
                    if _jmodel:
                        _allowed_probe.add(_jmodel)
                    if _probe_model not in _allowed_probe:
                        return self._json(400, {"error": {"code": "MODEL_NOT_ALLOWED",
                                                           "message": _probe_model}})
                    _pcfg = k.config.get("privacy", {}) or {}
                    if k.config.get("_privacy") or _pcfg.get("enabled"):
                        if _probe_model not in (_pcfg.get("allowed_models") or []):
                            return self._json(403, {"error": {"code": "PRIVACY_DENIED",
                                                               "message": _probe_model}})
                    _pres = k.gateway.native_tools_probe(_probe_model)
                    # Accounted like any other model spend (gateway
                    # cooldown in native_tools_probe bounds repetition).
                    try:
                        k.ledger.append(
                            "model.native_probe", "api",
                            f"{_probe_model} supported={_pres.get('supported')} "
                            f"{_pres.get('latency_ms', 0)}ms",
                            {"model": _probe_model,
                             "supported": bool(_pres.get("supported")),
                             "tokens": int((_pres.get("usage") or {}).get("total_tokens") or 0),
                             "cached": bool(_pres.get("cached"))},
                            model=_probe_model)
                    except Exception:  # noqa: BLE001
                        pass
                    return self._json(200, _pres)
                if path == "/api/providers/test":
                    from . import connections as _conns
                    api_key = body.get("api_key") or None
                    if not api_key and body.get("name"):
                        # Stored keys are host-bound: only ever send one to
                        # the exact base_url it was saved for.
                        _want = str(body.get("base_url", "")).strip().rstrip("/")
                        for _c in _conns.list_connections(k.base)["connections"]:
                            if _c["name"] == str(body["name"]) and \
                                    (_c.get("base_url") or "").strip().rstrip("/") == _want:
                                api_key = _conns.read_key(k.base, str(body["name"]))
                                break
                    res = _conns.test_endpoint(str(body.get("base_url", "")), api_key)
                    return self._json(200 if res["ok"] else 502, res)
                if path == "/api/providers/import-opencode":
                    from . import connections as _conns
                    res = _conns.import_opencode_providers(k.base)
                    return self._json(200 if res.get("ok") else 404, res)
                if path == "/api/providers/connections":
                    from . import connections as _conns
                    res = _conns.save_connection(
                        k.base, str(body.get("name", "")), str(body.get("base_url", "")),
                        str(body.get("api_key", "")) or None)
                    if not res.get("ok"):
                        return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                            "message": res.get("error", "invalid connection")}})
                    return self._json(201, res)
                if path == "/api/providers/connections/refresh":
                    from . import connections as _conns
                    res = _conns.refresh_connection(k.base, str(body.get("name", "")))
                    try:
                        k.gateway.set_routes(_conns.build_routes(k.base))
                    except Exception:  # noqa: BLE001
                        pass
                    return self._json(404 if res.get("error") == "NOT_FOUND" else 200, res)
                if path == "/api/providers/connections/activate":
                    from . import connections as _conns
                    res = _conns.apply_connection(k, str(body.get("name", "")))
                    return self._json(404 if res.get("error") == "NOT_FOUND" else 200, res)
                if path == "/api/providers/connections/delete":
                    from . import connections as _conns
                    res = _conns.delete_connection(k.base, str(body.get("name", "")))
                    return self._json(404 if res.get("error") == "NOT_FOUND" else 200, res)
                if path.startswith("/api/marketplace/"):
                    return self._marketplace(path, body)
                if path.startswith("/api/ichi/"):
                    ichi = getattr(k, "ichi", None)
                    if ichi is None:
                        return self._json(503, {"error": {"code": "ICHI_UNAVAILABLE"}})
                    action = path.rsplit("/", 1)[-1]
                    try:
                        if action == "remember":
                            entry = ichi.remember(
                                str(body.get("text", "")), kind=str(body.get("kind", "fact")),
                                tags=body.get("tags") or None, entities=body.get("entities"),
                                source=str(body.get("source", "user")),
                                pinned=bool(body.get("pinned", False)))
                            return self._json(201, {"entry": entry})
                        if action == "recall":
                            hits = ichi.recall(str(body.get("query", "")),
                                               limit=_safe_int(body.get("limit", 10), 10, lo=1, hi=100))
                            return self._json(200, {"hits": hits})
                        if action == "link":
                            link = ichi.link(str(body.get("from", "")), str(body.get("to", "")),
                                              str(body.get("relation", "")),
                                              float(body.get("weight", 1.0)))
                            return self._json(201, {"link": link})
                        if action == "forget":
                            return self._json(200, {"forgotten": ichi.forget(str(body.get("id", "")))})
                        if action == "pin":
                            entry = ichi.pin(str(body.get("id", "")), bool(body.get("pinned", True)))
                            return self._json(200 if entry else 404, {"entry": entry})
                    except RuntimeError as e:
                        return self._json(503, {"error": {"code": "ICHI_LOCKED", "message": str(e)}})
                    except (ValueError, KeyError) as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                    return self._json(404, {"error": {"code": "NOT_FOUND", "message": path}})
                if path == "/api/attachments":
                    import base64 as _b64
                    store = getattr(k, "attachments", None)
                    if store is None:
                        return self._json(503, {"error": {"code": "ATTACHMENTS_UNAVAILABLE"}})
                    try:
                        data = _b64.b64decode(str(body.get("content_base64", "")), validate=True)
                    except Exception:  # noqa: BLE001
                        return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                           "message": "content_base64 is not valid base64"}})
                    try:
                        record = store.ingest(str(body.get("name", "attachment")),
                                              data, body.get("content_type"))
                    except ValueError as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                    return self._json(201, {"attachment": record})
                if path == "/api/triggers":
                    reg = getattr(k, "triggers", None)
                    if reg is None:
                        return self._json(503, {"error": {"code": "TRIGGERS_UNAVAILABLE"}})
                    try:
                        trig = reg.create(str(body.get("name", "")),
                                          str(body.get("goal_template", "")),
                                          str(body.get("secret_ref", "")))
                    except ValueError as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                    return self._json(201, {"trigger": trig})
                if path in ("/api/triggers/enable", "/api/triggers/delete"):
                    reg = getattr(k, "triggers", None)
                    if reg is None:
                        return self._json(503, {"error": {"code": "TRIGGERS_UNAVAILABLE"}})
                    if path.endswith("/enable"):
                        res = reg.set_enabled(str(body.get("id", "")), bool(body.get("enabled", True)))
                        return self._json(200 if res.get("ok") is not False else 404, {"trigger": res})
                    res = reg.delete(str(body.get("id", "")))
                    return self._json(200 if res.get("ok") else 404, res)
                if path == "/api/connectors/register":
                    reg = getattr(k, "connectors", None)
                    if reg is None:
                        return self._json(503, {"error": {"code": "CONNECTORS_UNAVAILABLE"}})
                    try:
                        rec = reg.register_pack(body.get("manifest") or {},
                                                str(body.get("content_hash", "")))
                    except ValueError as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                    return self._json(201, {"connector": rec})
                if path == "/api/connectors/verify":
                    import base64 as _b64
                    reg = getattr(k, "connectors", None)
                    if reg is None:
                        return self._json(503, {"error": {"code": "CONNECTORS_UNAVAILABLE"}})
                    try:
                        data = _b64.b64decode(str(body.get("content_base64", "")), validate=True)
                    except Exception:  # noqa: BLE001
                        return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                           "message": "content_base64 invalid"}})
                    res = reg.verify_pack(str(body.get("name", "")), data)
                    return self._json(200, res)
                if path == "/api/campaigns":
                    store = getattr(k, "campaigns", None)
                    if store is None:
                        return self._json(503, {"error": {"code": "CAMPAIGNS_UNAVAILABLE"}})
                    try:
                        camp = store.create(str(body.get("title", "")), str(body.get("goal", "")),
                                            slices=body.get("slices"),
                                            max_tokens=body.get("max_tokens"))
                    except Exception as e:  # noqa: BLE001
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                    return self._json(201, {"campaign": camp})
                if path.startswith("/api/campaigns/"):
                    store = getattr(k, "campaigns", None)
                    if store is None:
                        return self._json(503, {"error": {"code": "CAMPAIGNS_UNAVAILABLE"}})
                    parts = path.split("/")
                    cid = body.get("id") or body.get("campaign_id") or (parts[3] if len(parts) > 3 else "")
                    action = parts[-1]
                    try:
                        if action == "activate":
                            camp = store.activate_slice(str(cid), str(body.get("slice", "")))
                        elif action == "evidence":
                            # Evidence must bind to a verifiable artifact,
                            # not a client-asserted bool: a real task_id
                            # (passed derives from its judge verdict when
                            # present) or a CAS hash present in the store.
                            _ref = str(body.get("evidence_ref", ""))
                            _passed = bool(body.get("passed", False))
                            _task = k.get_task(_ref) if _ref else None
                            if _task:
                                _judge = [s for s in (_task.get("steps") or [])
                                          if s.get("tool_name") == "judge"]
                                if not _judge:
                                    return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                                       "message": "evidence task has no judge verdict; cannot certify"}})
                                # Outcome-bound: judge accept AND task reached the gate.
                                _passed = (_judge[-1].get("status") == "accept"
                                           and _task.get("status") in ("awaiting_gate", "done"))
                            elif len(_ref) == 64 and \
                                    all(c in "0123456789abcdef" for c in _ref.lower()) and \
                                    k.cas.exists(_ref):
                                pass  # CAS-bound artifact; client bool stands
                            else:
                                return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                                   "message": "evidence_ref must be an existing task_id or a CAS hash in store"}})
                            camp = store.record_evidence(
                                str(cid), str(body.get("slice", "")),
                                str(body.get("criterion", "")), _ref, _passed)
                        elif action == "spawn":
                            ws = str(body.get("workspace_dir", "."))
                            camp = store.spawn_workers(
                                str(cid), str(body.get("slice", "")),
                                body.get("lanes") or [],
                                lambda goal: k.create_task(goal, ws, pilot="tagflow"))
                        elif action == "integrate":
                            camp = store.integrate(str(cid), slices=body.get("slices"))
                        elif action == "spend":
                            camp = store.add_spend(str(cid), _safe_int(body.get("tokens", 0), 0, lo=0, hi=10**9))
                        else:
                            return self._json(404, {"error": {"code": "NOT_FOUND", "message": path}})
                    except Exception as e:  # noqa: BLE001 - CampaignError/ValueError -> 400
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                    return self._json(200, {"campaign": camp})
                if path == "/api/github/probe":
                    gh = getattr(k, "github", None)
                    if gh is None:
                        return self._json(503, {"error": {"code": "GITHUB_UNAVAILABLE"}})
                    _cwd = self._confine_cwd(body.get("cwd", "."))
                    if _cwd is None:
                        return self._json(403, {"error": {"code": "BAD_PATH",
                                                           "message": "cwd escapes workspace root"}})
                    return self._json(200, gh.probe(cwd=_cwd))
                if path == "/api/github/issue-spec":
                    gh = getattr(k, "github", None)
                    if gh is None:
                        return self._json(503, {"error": {"code": "GITHUB_UNAVAILABLE"}})
                    _cwd = self._confine_cwd(body.get("cwd", "."))
                    if _cwd is None:
                        return self._json(403, {"error": {"code": "BAD_PATH",
                                                           "message": "cwd escapes workspace root"}})
                    return self._json(200, gh.issue_to_spec(str(body.get("issue", "")), cwd=_cwd))
                if path == "/api/github/ci":
                    gh = getattr(k, "github", None)
                    if gh is None:
                        return self._json(503, {"error": {"code": "GITHUB_UNAVAILABLE"}})
                    _cwd = self._confine_cwd(body.get("cwd", "."))
                    if _cwd is None:
                        return self._json(403, {"error": {"code": "BAD_PATH",
                                                           "message": "cwd escapes workspace root"}})
                    return self._json(200, gh.ci_status(str(body.get("pr", "")), cwd=_cwd))
                if path == "/api/cua/observe":
                    cua = getattr(k, "cua", None)
                    if cua is None:
                        return self._json(503, {"error": {"code": "CUA_UNAVAILABLE"}})
                    kw = {}
                    if body.get("pid") is not None:
                        kw["pid"] = body.get("pid")
                    if body.get("window_id") is not None:
                        kw["window_id"] = body.get("window_id")
                    res = cua.observe(body.get("pid_or_window"), **kw) if kw else cua.observe(body.get("pid_or_window"))
                    return self._json(200, res)
                if path == "/api/cua/act":
                    cua = getattr(k, "cua", None)
                    if cua is None:
                        return self._json(503, {"error": {"code": "CUA_UNAVAILABLE"}})
                    res = cua.act(str(body.get("ref", "")), str(body.get("verb", "")),
                                  body.get("value"))
                    k.ledger.append("cua.act", "kernel",
                                    f"{body.get('verb','')} {body.get('ref','')}"[:200],
                                    {"ok": bool(res.get("ok"))})
                    return self._json(200, res)
                if path == "/api/adapt/analyze":
                    analyzer = getattr(k, "analyzer", None)
                    if analyzer is None:
                        return self._json(503, {"error": {"code": "ADAPT_UNAVAILABLE"}})
                    return self._json(200, analyzer.analyze(str(body.get("goal", "")),
                                                           body.get("success_criteria_hint")))
                if path.startswith("/api/selfupdate/"):
                    su = getattr(k, "selfupdate", None)
                    if su is None:
                        return self._json(503, {"error": {"code": "SELFUPDATE_UNAVAILABLE"}})
                    action = path.rsplit("/", 1)[-1]
                    if action == "propose":
                        content = body.get("content", "")
                        if isinstance(content, str):
                            content = content.encode("utf-8")
                        res = su.propose(str(body.get("kind", "skill")),
                                         str(body.get("target", "")),
                                         content, str(body.get("author", "user")),
                                         tier=body.get("tier"))
                        return self._json(201 if res.get("ok") else 400, res)
                    if action == "eval":
                        return self._json(200, su.shadow_eval(str(body.get("id", ""))))
                    if action == "apply":
                        res = su.apply(str(body.get("id", "")),
                                       approve=body.get("approve") is True,
                                       approver=body.get("approver"))
                        return self._json(200 if res.get("ok") else 409, res)
                    if action == "rollback":
                        res = su.rollback(body.get("approver"))
                        return self._json(200 if res.get("ok") else 409, res)
                    return self._json(404, {"error": {"code": "NOT_FOUND", "message": path}})
                if path == "/api/skills/mine":
                    try:
                        _lim = int(body.get("limit", 10))
                    except (TypeError, ValueError):
                        _lim = 10
                    return self._json(200, k.mine_skills(limit=max(1, min(50, _lim))))
                if path == "/api/skills/draft":
                    if k.forge is None:
                        return self._json(503, {"error": {"code": "FORGE_UNAVAILABLE"}})
                    t = k.get_task(body.get("task_id", "") or "")
                    if not t:
                        return self._json(404, {"error": {"code": "NOT_FOUND", "message": "task"}})
                    d = k.forge.draft_from_task(t, t.get("steps", []))
                    k.ledger.append("skill.drafted", "kernel", d["id"], {"draft": d["id"]}, task_id=t["task_id"])
                    return self._json(201, d)
                if path.startswith("/api/skills/drafts/") and path.endswith("/eval"):
                    if k.forge is None:
                        return self._json(503, {"error": {"code": "FORGE_UNAVAILABLE"}})
                    did = path.split("/")[4]
                    res = k.forge.shadow_eval(did)
                    return self._json(404 if res.get("error") else 200, res)
                if path.startswith("/api/skills/drafts/") and path.endswith("/promote"):
                    if k.forge is None:
                        return self._json(503, {"error": {"code": "FORGE_UNAVAILABLE"}})
                    if body.get("approve") is not True:
                        return self._json(409, {"error": {"code": "HUMAN_APPROVAL_REQUIRED",
                                                          "message": "promotion needs approve:true"}})
                    did = path.split("/")[4]
                    res = k.forge.promote(did)
                    if res.get("ok"):
                        k.ledger.append("skill.promoted", "kernel", did, {"draft": did})
                    return self._json(200 if res.get("ok") else 404, res)
                if path == "/api/mcp/register":
                    if k.mcp is None:
                        return self._json(503, {"error": {"code": "MCP_UNAVAILABLE"}})
                    res = k.mcp.register(body.get("name", ""), body.get("command"))
                    return self._json(200 if res.get("status") == "ok" else 409, res)
                if path == "/api/mcp/call":
                    if k.mcp is None:
                        return self._json(503, {"error": {"code": "MCP_UNAVAILABLE"}})
                    return self._json(200, k.mcp.call(body.get("server", ""), body.get("tool", ""),
                                                      body.get("args") or {}))
                if path == "/api/meeting/ab-async":
                    try:
                        return self._json(201, k.meeting_ab_async(
                            body.get("workspace_dir", "."), n=int(body.get("n", 3)),
                            pilot=body.get("pilot", "fake")))
                    except (ValueError, TypeError) as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                if path == "/api/meeting":
                    try:
                        rec = k.meeting(body.get("goal", ""), body.get("workspace_dir", "."),
                                        pilot=body.get("pilot", "tagflow"))
                        return self._json(201, rec)
                    except ValueError as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                if path == "/api/kazoku":
                    try:
                        rec = k.kazoku(body.get("steps") or [], body.get("workspace_dir", "."),
                                       pilot=body.get("pilot", "tagflow"),
                                       tempo=body.get("tempo", "lanes"), goal=body.get("goal"),
                                       sequential=bool(body.get("sequential", False)),
                                       auto_merge=bool(body.get("auto_merge", False)))
                        return self._json(201, rec)
                    except ValueError as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                if path.startswith("/api/kazoku/") and path.endswith("/merge"):
                    kid = path.split("/")[3]
                    res = k.kazoku_merge(kid)
                    return self._json(200 if not res.get("error") else 404, res)
                if path == "/api/dex/register":
                    try:
                        rec = k.register_dex(body.get("name", ""), body.get("workspace_dir", "."),
                                             body.get("goal_template", ""),
                                             pilot=body.get("pilot", "tagflow"),
                                             adapter=body.get("adapter"))
                        return self._json(201, rec)
                    except ValueError as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                if path.startswith("/api/dex/") and path.endswith("/run"):
                    name = path.split("/")[3]
                    res = k.run_dex(name)
                    return self._json(200 if res.get("ok") else 404, res)
                if path == "/api/jobs/register":
                    try:
                        rec = k.register_job(body.get("name", ""), body.get("goal", ""),
                                             body.get("workspace_dir", "."), body.get("interval_s", 60),
                                             pilot=body.get("pilot", "tagflow"), cron=body.get("cron"))
                        return self._json(201, rec)
                    except ValueError as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST", "message": str(e)}})
                if path == "/api/jobs/delete":
                    return self._json(200, k.delete_job(body.get("name", "")))
                if path == "/api/browser/lease":
                    action = body.get("action", "status")
                    owner = str(body.get("owner", "kyoudai"))
                    if action == "acquire":
                        lease = k.browser.acquire_lease(owner)
                        return self._json(200 if lease else 409, {"lease": lease})
                    if action == "release":
                        return self._json(200, {"released": k.browser.release_lease(owner)})
                    if action == "takeover":
                        return self._json(200, {"lease": k.browser.takeover(owner)})
                    return self._json(200, {"lease": k.browser.lease()})
                if path == "/api/phone/push":
                    from . import phone as _phone
                    return self._json(200, _phone.push(body.get("local", ""), body.get("remote", ""),
                                                       body.get("root", ".")))
                if path == "/api/phone/pull":
                    from . import phone as _phone
                    return self._json(200, _phone.pull(body.get("remote", ""), body.get("local", ""),
                                                       body.get("root", ".")))
                if path == "/api/spec":
                    res = k.spec_from_issue(body.get("text", ""))
                    return self._json(201 if not res.get("error") else 400, res)
                if path.startswith("/api/tasks/") and path.endswith("/pr-prep"):
                    tid = path.split("/")[3]
                    res = k.pr_prep(tid)
                    return self._json(200 if not res.get("error") else 404, res)
                if path.startswith("/api/tasks/") and path.endswith("/coverage"):
                    tid = path.split("/")[3]
                    res = k.coverage_report(tid)
                    return self._json(200 if not res.get("error") else 404, res)
                if path == "/api/backup":
                    return self._json(201, k.backup())
                if path.startswith("/api/tasks/") and path.endswith("/clarify"):
                    tid = path.split("/")[3]
                    res = k.clarify(tid, body.get("answer", ""))
                    code = 409 if isinstance(res, dict) and res.get("error") else 200
                    return self._json(code, res)
                if path.startswith("/api/tasks/") and path.endswith("/resume"):
                    tid = path.split("/")[3]
                    res = k.resume_task(tid)
                    if not res.get("ok") and res.get("status") is None:
                        return self._json(404, {"error": {"code": "NOT_FOUND", "message": "task"}})
                    return self._json(200 if res.get("ok") else 409, {"task_id": tid, **res})
                if path.startswith("/api/tasks/") and path.endswith("/cancel"):
                    tid = path.split("/")[3]
                    res = k.cancel(tid)
                    if isinstance(res, dict) and not res.get("ok", True):
                        return self._json(409, {"task_id": tid, "status": res.get("status"),
                                                 "error": "task is already terminal"})
                    return self._json(200, {"task_id": tid, "status": "cancelled"})
                if path.startswith("/api/tasks/") and path.endswith("/fork"):
                    tid = path.split("/")[3]
                    res = k.fork_task(tid)
                    return self._json(201 if res.get("ok") else 404, res)
                if path.startswith("/api/tasks/") and path.endswith("/diffs/apply"):
                    tid = path.split("/")[3]
                    res = k.apply_diffs(tid, body.get("paths"))
                    code = 409 if res.get("error") else 200
                    return self._json(code, res)
                if path == "/api/terminal/sessions":
                    try:
                        info = outer.terminals.spawn(str(body.get("kind") or "shell"),
                                                      cwd=body.get("cwd"))
                    except TerminalUnavailable as e:
                        return self._json(404, {"error": {"code": "AGENT_NOT_AVAILABLE",
                                                           "message": str(e)}})
                    except ValueError as e:
                        return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                           "message": str(e)}})
                    return self._json(201, info)
                if path.startswith("/api/terminal/sessions/"):
                    _seg = path.split("/")
                    _sid = _seg[4] if len(_seg) > 4 else ""
                    _action = _seg[5] if len(_seg) > 5 else ""
                    try:
                        if _action == "input":
                            _data = body.get("data", "")
                            if not isinstance(_data, str):
                                return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                                   "message": "data must be a string"}})
                            if len(_data) > 65536:
                                return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                                   "message": "data too large"}})
                            return self._json(200, outer.terminals.write_input(_sid, _data))
                        if _action == "resize":
                            try:
                                _cols = int(body.get("cols") or 100)
                                _rows = int(body.get("rows") or 30)
                            except (TypeError, ValueError):
                                return self._json(400, {"error": {"code": "BAD_REQUEST",
                                                                   "message": "cols/rows must be integers"}})
                            return self._json(200, outer.terminals.resize(_sid, _cols, _rows))
                        if _action == "kill":
                            return self._json(200, outer.terminals.kill(_sid))
                    except KeyError:
                        return self._json(404, {"error": {"code": "NOT_FOUND",
                                                           "message": "terminal session"}})
                    except ValueError as e:
                        _code = 409 if "not running" in str(e) else 400
                        return self._json(_code, {"error": {"code": "BAD_REQUEST",
                                                             "message": str(e)}})
                    return self._json(404, {"error": {"code": "NOT_FOUND", "message": path}})
                return self._json(404, {"error": {"code": "NOT_FOUND", "message": path}})

        self.server = ThreadingHTTPServer((host, port), Handler)
        self.host = host
        self.port = self.server.server_address[1]

    def serve_forever(self):
        self.server.serve_forever()
