"""MCP Gateway (inbound, stdio transport) — v2.

Registration pins sha256(command). Re-registering with a different command
suspends the server (schema-drift guard). Calls go through one cached
subprocess per server (initialize handshake once, no sampling capability),
JSON-RPC 2.0 over stdio newline-delimited messages. Results are stripped of
image content (recursively) and re-enter the native envelope shape.
Browser-automation servers are rejected outright (case-insensitive).
"""
import hashlib
import json
import os
import select
import subprocess
import threading
import time
from pathlib import Path

from .protocol import err, ok

_BANNED = ("chrom", "playwright", "selenium", "puppeteer", "webdriver")

# Secrets that must never leak into a spawned MCP server's environment.
_SENSITIVE_ENV = ("KYOUDAI_TOKEN", "KYOUDAI_VAULT_PASSPHRASE",
                  "DEEPAICODE2API_API_KEY", "KYOUDAI_MODEL_API_KEY",
                  "GITHUB_TOKEN", "GH_TOKEN", "DATABASE_URL",
                  "VAULT_PASSPHRASE")
_SENSITIVE_SUFFIXES = ("_API_KEY", "_TOKEN", "_SECRET", "_PASSWORD",
                       "_PASSWD", "_KEY", "_PASS")


def _scrubbed_env():
    return {k: v for k, v in os.environ.items()
            if k not in _SENSITIVE_ENV
            and not k.upper().endswith(_SENSITIVE_SUFFIXES)}


def _write_line(proc, text):
    """Write one line to a server stdin in whichever mode it speaks
    (binary bufsize=0 for spawned procs, text for injected fakes)."""
    if proc.stdin is None:
        raise RuntimeError("mcp EOF (server died)")
    try:
        proc.stdin.write(text.encode("utf-8"))
    except TypeError:
        proc.stdin.write(text)
    proc.stdin.flush()


def _hash_cmd(command):
    return hashlib.sha256(json.dumps(command, sort_keys=True).encode("utf-8")).hexdigest()


def _strip_images(obj):
    if isinstance(obj, list):
        return [_strip_images(x) for x in obj
                if not (isinstance(x, dict) and x.get("type") == "image")]
    if isinstance(obj, dict):
        return {k: _strip_images(v) for k, v in obj.items()}
    return obj


def _terminate(proc):
    try:
        if proc.poll() is not None:
            return
        proc.terminate()
        proc.wait(timeout=2)
    except Exception:  # noqa: BLE001 - kill fallback
        try:
            proc.kill()
        except Exception:  # noqa: BLE001
            pass
        try:
            proc.wait(timeout=2)
        except Exception:  # noqa: BLE001
            pass
    finally:
        for stream in (getattr(proc, "stdin", None), getattr(proc, "stdout", None)):
            try:
                if stream is not None:
                    stream.close()
            except Exception:  # noqa: BLE001
                pass


class McpGateway:
    def __init__(self, state_dir):
        self.dir = Path(state_dir) / "mcp"
        self.dir.mkdir(parents=True, exist_ok=True)
        self.reg_path = self.dir / "servers.json"
        self._lock = threading.RLock()
        self._procs = {}
        self._tools_cache = {}
        self._server_locks = {}
        self._proc_locks = {}
        self._proc_server = {}  # id(proc) -> server name
        self._read_buffers = {}  # id(proc) -> bytearray (bytes past last line)
        self._next_id = 1
        self.servers = {}
        if self.reg_path.is_file():
            try:
                loaded = json.loads(self.reg_path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                loaded = {}
            if isinstance(loaded, dict):
                self.servers = loaded

    def _save(self):
        with self._lock:
            self.dir.mkdir(parents=True, exist_ok=True)
            tmp = self.reg_path.with_name(self.reg_path.name + f".{os.getpid()}.tmp")
            try:
                tmp.write_text(json.dumps(self.servers, indent=1), encoding="utf-8")
                os.replace(tmp, self.reg_path)
            finally:
                try:
                    if tmp.exists():
                        tmp.unlink()
                except OSError:
                    pass

    def _server_lock(self, name):
        with self._lock:
            lock = self._server_locks.get(name)
            if lock is None:
                lock = threading.RLock()
                self._server_locks[name] = lock
            return lock

    def _proc_lock(self, proc):
        with self._lock:
            lock = self._proc_locks.get(id(proc))
            if lock is None:
                lock = threading.RLock()
                self._proc_locks[id(proc)] = lock
            return lock

    def _rpc_lock(self, proc, name=None):
        if name is not None:
            return self._server_lock(name)
        with self._lock:
            mapped = self._proc_server.get(id(proc))
        if mapped is not None:
            return self._server_lock(mapped)
        return self._proc_lock(proc)

    def _drop_proc_state_locked(self, proc):
        """Caller must hold self._lock."""
        if proc is not None:
            self._proc_server.pop(id(proc), None)
            self._read_buffers.pop(id(proc), None)

    def _evict(self, name):
        with self._lock:
            proc = self._procs.pop(name, None)
            self._tools_cache.pop(name, None)
            self._drop_proc_state_locked(proc)
        if proc is not None:
            _terminate(proc)

    def register(self, name, command):
        if not isinstance(name, str) or not name.strip():
            return err("SCHEMA_ERROR", "mcp server needs a name")
        if not isinstance(command, list) or not command or not all(
                isinstance(c, str) for c in command):
            return err("SCHEMA_ERROR", "mcp register requires command argv list")
        joined = " ".join(command).lower()
        if any(b in joined for b in _BANNED):
            return err("POLICY_DENY",
                       "browser-automation MCP servers are rejected (banned-browser policy)")
        h = _hash_cmd(command)
        drifted = False
        with self._lock:
            cur = self.servers.get(name)
            if cur and cur.get("hash") != h:
                cur["suspended"] = True
                cur["suspend_reason"] = "command hash changed (drift)"
                self._save()
                drifted = True
            else:
                self.servers[name] = {
                    "command": list(command), "hash": h, "suspended": False,
                    "suspend_reason": None,
                    "registered_ms": int(time.time() * 1000)}
                self._save()
        if drifted:
            self._evict(name)
            return err("SCHEMA_DRIFT",
                       f"{name} command changed since registration; suspended")
        return ok(f"registered mcp server {name}",
                  artifacts=[{"kind": "mcp_server", "hash": h}])

    def list_servers(self):
        with self._lock:
            return [{"name": n, "hash": v.get("hash"),
                     "suspended": bool(v.get("suspended")),
                     "command": v.get("command")}
                    for n, v in sorted(self.servers.items())
                    if isinstance(v, dict)]

    def _session(self, name):
        # Per-server lock held across check-and-spawn+handshake: two racing
        # callers spawn at most one process (RLock: _rpc re-enters below).
        with self._server_lock(name):
            with self._lock:
                cfg = self.servers.get(name)
                if cfg is not None and cfg.get("suspended"):
                    raise RuntimeError(
                        f"mcp server {name!r} suspended: "
                        f"{cfg.get('suspend_reason', 'drift')}")
                proc = self._procs.get(name)
                if proc is not None and proc.poll() is None:
                    return proc
                if proc is not None:  # dead proc: drop it and any stale cache
                    self._procs.pop(name, None)
                    self._tools_cache.pop(name, None)
                    self._drop_proc_state_locked(proc)
                if not cfg:
                    raise RuntimeError(f"unknown mcp server {name!r}")
                command = cfg.get("command")
                if isinstance(command, list):
                    command = list(command)
            if not isinstance(command, list) or not command:
                raise RuntimeError(f"mcp server {name!r} has no command")
            try:
                # Binary, unbuffered: _readline uses os.read on the fd, so no
                # Python-level buffer can hide bytes from select(). The
                # spawned environment has harness secrets scrubbed out.
                proc = subprocess.Popen(command, stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, bufsize=0,
                                        env=_scrubbed_env())
            except Exception as e:  # noqa: BLE001 - callers guard RuntimeError
                raise RuntimeError(f"mcp server {name!r} failed to spawn: {e}") from e
            with self._lock:
                self._procs[name] = proc
                self._proc_server[id(proc)] = name
                self._read_buffers.setdefault(id(proc), bytearray())
            try:
                self._rpc(proc, "initialize", {
                    "protocolVersion": "2024-11-05", "capabilities": {},
                    "clientInfo": {"name": "kyoudai-gateway", "version": "0.1"}},
                    timeout=15, name=name)
                _write_line(proc, json.dumps(
                    {"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            except Exception as e:  # noqa: BLE001 - clean up, surface RuntimeError
                with self._lock:
                    if self._procs.get(name) is proc:
                        self._procs.pop(name, None)
                    self._tools_cache.pop(name, None)
                    self._drop_proc_state_locked(proc)
                _terminate(proc)
                if isinstance(e, RuntimeError):
                    raise
                raise RuntimeError(f"mcp server {name!r} handshake failed: {e}") from e
            return proc

    def _readline(self, proc, method, timeout=15):
        """Read one newline-terminated line from the server stdout.

        Uses os.read on the raw fd (spawned procs are bufsize=0 binary, so
        nothing is buffered inside Python that select() cannot see), with
        our own per-proc leftover buffer for bytes past the last newline.
        Falls back to plain readline() for streams without a real fd
        (e.g. StringIO fakes injected by tests)."""
        stdout = getattr(proc, "stdout", None)
        if stdout is None:
            raise RuntimeError(f"mcp {method} EOF (server died)")
        with self._lock:
            buf = self._read_buffers.setdefault(id(proc), bytearray())
        idx = buf.find(b"\n")
        if idx != -1:
            line = bytes(buf[:idx + 1])
            del buf[:idx + 1]
            return line.decode("utf-8", "replace")
        fd = None
        try:
            candidate = stdout.fileno()
        except Exception:  # noqa: BLE001 - StringIO etc. have no fd
            candidate = None
        if isinstance(candidate, int):
            fd = candidate
        if fd is None:
            try:
                line = stdout.readline()
            except Exception as e:  # noqa: BLE001
                raise RuntimeError(f"mcp {method} EOF (server died)") from e
            if not line:
                raise RuntimeError(f"mcp {method} EOF (server died)")
            if isinstance(line, bytes):
                return line.decode("utf-8", "replace")
            return line
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            idx = buf.find(b"\n")
            if idx != -1:
                line = bytes(buf[:idx + 1])
                del buf[:idx + 1]
                return line.decode("utf-8", "replace")
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                raise RuntimeError(f"mcp {method} timed out")
            ready, _, _ = select.select([fd], [], [], remaining)
            if not ready:
                raise RuntimeError(f"mcp {method} timed out")
            try:
                chunk = os.read(fd, 65536)
            except BlockingIOError:
                continue
            except OSError as e:
                raise RuntimeError(f"mcp {method} EOF (server died)") from e
            if not chunk:
                with self._lock:
                    self._read_buffers.pop(id(proc), None)
                raise RuntimeError(f"mcp {method} EOF (server died)")
            buf.extend(chunk)
            if len(buf) > 4_000_000:
                # A server spewing an unbounded line must not OOM us:
                # drop the partial buffer and fail this RPC.
                del buf[:]
                raise RuntimeError(f"mcp {method} line too large (>4MB)")

    def _rpc(self, proc, method, params, timeout=15, name=None):
        # Per-server lock across write+read: concurrent callers of one
        # server can never interleave a request/response pair, and the
        # reply id is verified against this request's id below.
        with self._rpc_lock(proc, name):
            with self._lock:
                rid = self._next_id
                self._next_id += 1
            try:
                _write_line(proc, json.dumps({
                    "jsonrpc": "2.0", "id": rid, "method": method,
                    "params": params}) + "\n")
            except RuntimeError:
                raise
            except Exception as e:  # noqa: BLE001
                raise RuntimeError(f"mcp {method} write failed: {e}") from e
            while True:
                line = self._readline(proc, method, timeout=timeout)
                try:
                    msg = json.loads(line)
                except ValueError as e:
                    raise RuntimeError(f"mcp {method} invalid JSON response") from e
                if not isinstance(msg, dict):
                    continue
                # Skip notifications / server requests ahead of the reply.
                if "method" in msg and "result" not in msg and "error" not in msg:
                    continue
                # Discard mismatched replies (wrong or missing id).
                if msg.get("id") != rid and msg.get("id") != str(rid):
                    continue
                break
            if isinstance(msg, dict) and msg.get("error"):
                raise RuntimeError(f"mcp {method} error: {msg['error']}")
            return msg.get("result") if isinstance(msg, dict) else None

    def tools(self, name):
        with self._lock:
            cfg = self.servers.get(name)
            if cfg is not None and cfg.get("suspended"):
                raise RuntimeError(
                    f"mcp server {name!r} suspended: "
                    f"{cfg.get('suspend_reason', 'drift')}")
            cached = self._tools_cache.get(name)
            if cached is not None:
                return list(cached)
        with self._server_lock(name):
            proc = self._session(name)
            res = self._rpc(proc, "tools/list", {}, name=name)
        tools = (res or {}).get("tools") if isinstance(res, dict) else []
        if not isinstance(tools, list):
            tools = []
        with self._lock:
            self._tools_cache[name] = tools
        return tools

    def list_all_tools(self):
        out = []
        try:
            with self._lock:
                names = [(n, bool(v.get("suspended")) if isinstance(v, dict) else False)
                         for n, v in sorted(self.servers.items())]
        except Exception:  # noqa: BLE001 - registry listing never raises
            return out
        for name, suspended in names:
            if suspended:
                continue
            try:
                server_tools = self.tools(name)
            except Exception:  # noqa: BLE001 - skip broken servers
                continue
            for t in server_tools:
                if not isinstance(t, dict):
                    continue
                tool_name = t.get("name")
                if not tool_name:
                    continue
                out.append({
                    "tool": f"mcp:{name}:{tool_name}",
                    "description": str(t.get("description") or "")[:120]})
        return out

    def call(self, name, tool, args):
        try:
            with self._server_lock(name):
                proc = self._session(name)
                res = self._rpc(proc, "tools/call",
                                {"name": tool, "arguments": args or {}},
                                name=name)
        except Exception as e:  # noqa: BLE001 - gateway never raises into kernel
            return err("MCP_ERROR", str(e)[:300])
        res = _strip_images(res)
        texts = []
        if isinstance(res, dict):
            content = res.get("content") or []
            if isinstance(content, list):
                for item in content:
                    if isinstance(item, dict) and item.get("type") == "text":
                        texts.append(str(item.get("text", ""))[:2000])
        summary = " ".join(texts).strip()[:300] or f"mcp {name}:{tool} ok"
        r = ok(summary)
        r["mcp_result"] = res
        return r

    def close_all(self):
        with self._lock:
            procs = list(self._procs.values())
            self._procs.clear()
            self._tools_cache.clear()
            for proc in procs:
                self._drop_proc_state_locked(proc)
        for proc in procs:
            _terminate(proc)
