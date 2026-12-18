"""PTY terminal sessions for the Tinsel IDE.

Loopback-only (the API host guard applies before these routes). A session
is a real PTY-backed child process: either the user's shell or an
allowlisted terminal AI agent CLI resolved from PATH. Clients cannot pass
arbitrary argv — `kind` selects server-side definitions only. Output is
polled with a character cursor (no websocket needed), input is written to
the PTY master, and dead sessions keep their buffered output until killed.
"""
import codecs
import fcntl
import os
import pty
import select
import shutil
import signal
import struct
import subprocess
import termios
import threading
import time
import uuid
from pathlib import Path

MAX_RUNNING_SESSIONS = 8
_MAX_RETAINED_SESSIONS = 24
_MAX_BUFFER_CHARS = 262144
_KEEP_BUFFER_CHARS = 196608

# (id, label, program resolved via PATH at spawn time)
AGENT_PROGRAMS = [
    ("opencode", "OpenCode", "opencode"),
    ("claude", "Claude Code", "claude"),
    ("codex", "Codex", "codex"),
    ("gemini", "Gemini CLI", "gemini"),
    ("goose", "Goose", "goose"),
    ("kimi", "Kimi Code", "kimi"),
    ("aider", "Aider", "aider"),
]


class TerminalUnavailable(Exception):
    """Requested agent CLI is not installed / not resolvable."""


def _set_winsize(fd, cols, rows):
    packed = struct.pack("HHHH", rows, cols, 0, 0)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, packed)


def _shell_path():
    shell = os.environ.get("SHELL", "")
    if shell and Path(shell).is_absolute() and os.access(shell, os.X_OK):
        return shell
    return shutil.which("bash") or shutil.which("sh") or "/bin/sh"


class _Session:
    def __init__(self, sid, kind, label, command, cwd, proc, master):
        self.id = sid
        self.kind = kind
        self.label = label
        self.command = command
        self.cwd = cwd
        self.proc = proc
        self.master = master
        self.decoder = codecs.getincrementaldecoder("utf-8")("replace")
        self.buf = ""
        self.base = 0  # chars dropped from the front of buf
        self.eof = False
        self.closed = False
        self.created_at = time.time()
        self.lock = threading.Lock()

    def info(self):
        code = self.proc.poll()
        return {
            "id": self.id,
            "kind": self.kind,
            "label": self.label,
            "command": self.command,
            "cwd": str(self.cwd),
            "pid": self.proc.pid,
            "alive": code is None,
            "exit_code": code,
            "created_at": self.created_at,
        }


class TerminalManager:
    def __init__(self, allowed_root, default_cwd=None):
        self.allowed_root = Path(allowed_root).resolve()
        self.default_cwd = Path(default_cwd).resolve() if default_cwd else self.allowed_root
        self._sessions = {}
        self._lock = threading.Lock()

    # -- catalogue ---------------------------------------------------------
    def agents(self):
        out = [{"id": "shell", "label": "Shell", "available": True,
                "path": _shell_path()}]
        for kind, label, program in AGENT_PROGRAMS:
            out.append({"id": kind, "label": label, "program": program,
                        "available": shutil.which(program) is not None,
                        "path": shutil.which(program)})
        return out

    def _resolve_argv(self, kind):
        if kind == "shell":
            path = _shell_path()
            return [path], "Shell"
        for agent_id, label, program in AGENT_PROGRAMS:
            if agent_id == kind:
                path = shutil.which(program)
                if not path:
                    raise TerminalUnavailable(
                        f"{label} ({program}) is not installed or not on PATH")
                return [path], label
        raise ValueError(f"unknown terminal kind: {kind}")

    def _resolve_cwd(self, cwd):
        if cwd:
            target = Path(str(cwd)).expanduser().resolve()
        else:
            target = self.default_cwd
            if not target.is_dir() or not self._inside(target):
                target = self.allowed_root
        if not target.is_dir():
            raise ValueError(f"cwd is not a directory: {cwd}")
        if not self._inside(target):
            raise ValueError("cwd escapes the workspace root")
        return target

    def _inside(self, target):
        return target == self.allowed_root or self.allowed_root in target.parents

    # -- lifecycle ---------------------------------------------------------
    def spawn(self, kind="shell", cwd=None):
        argv, label = self._resolve_argv(kind)
        workdir = self._resolve_cwd(cwd)
        with self._lock:
            self._prune_locked()
            running = sum(1 for s in self._sessions.values() if s.proc.poll() is None)
            if running >= MAX_RUNNING_SESSIONS:
                raise ValueError(
                    f"terminal session limit reached ({MAX_RUNNING_SESSIONS} running)")
            sid = "term-" + uuid.uuid4().hex[:8]
            while sid in self._sessions:
                sid = "term-" + uuid.uuid4().hex[:8]
        master, slave = pty.openpty()
        try:
            _set_winsize(master, 100, 30)
            env = dict(os.environ)
            env["TERM"] = "xterm-256color"
            env.setdefault("COLUMNS", "100")
            env.setdefault("LINES", "30")
            proc = subprocess.Popen(
                argv, stdin=slave, stdout=slave, stderr=slave,
                cwd=str(workdir), env=env, start_new_session=True,
                close_fds=True)
        finally:
            os.close(slave)
        os.set_blocking(master, False)
        sess = _Session(sid, kind, label, " ".join(argv), workdir, proc, master)
        with self._lock:
            self._sessions[sid] = sess
        return sess.info()

    def _prune_locked(self):
        # Caller holds self._lock. Drop oldest dead sessions past the cap.
        dead = [s for s in self._sessions.values() if s.proc.poll() is not None]
        dead.sort(key=lambda s: s.created_at)
        while len(self._sessions) > _MAX_RETAINED_SESSIONS and dead:
            old = dead.pop(0)
            self._close_locked(old)
            del self._sessions[old.id]

    def _close_locked(self, sess):
        if not sess.closed:
            sess.closed = True
            try:
                os.close(sess.master)
            except OSError:
                pass

    def _get(self, sid):
        with self._lock:
            sess = self._sessions.get(sid)
        if sess is None:
            raise KeyError(sid)
        return sess

    def list_sessions(self):
        with self._lock:
            sessions = list(self._sessions.values())
        out = []
        for sess in sessions:
            self._drain(sess)
            out.append(sess.info())
        out.sort(key=lambda i: i["created_at"])
        return out

    # -- IO ------------------------------------------------------------------
    def _drain(self, sess):
        with sess.lock:
            if sess.closed or sess.eof:
                return
            for _ in range(8):
                try:
                    data = os.read(sess.master, 65536)
                except BlockingIOError:
                    break
                except OSError:
                    sess.eof = True
                    break
                if not data:
                    sess.eof = True
                    break
                sess.buf += sess.decoder.decode(data)
                if len(sess.buf) > _MAX_BUFFER_CHARS:
                    drop = len(sess.buf) - _KEEP_BUFFER_CHARS
                    sess.buf = sess.buf[drop:]
                    sess.base += drop

    def get_output(self, sid, cursor=0):
        sess = self._get(sid)
        self._drain(sess)
        with sess.lock:
            total = sess.base + len(sess.buf)
            try:
                cursor = max(0, int(cursor))
            except (TypeError, ValueError):
                cursor = 0
            if cursor < sess.base or cursor > total:
                return {"id": sid, "output": sess.buf, "cursor": total,
                        "base": sess.base, "reset": True,
                        "alive": sess.proc.poll() is None,
                        "exit_code": sess.proc.poll()}
            return {"id": sid, "output": sess.buf[cursor - sess.base:],
                    "cursor": total, "base": sess.base, "reset": False,
                    "alive": sess.proc.poll() is None,
                    "exit_code": sess.proc.poll()}

    def get_info(self, sid):
        sess = self._get(sid)
        self._drain(sess)
        return sess.info()

    def write_input(self, sid, data):
        sess = self._get(sid)
        if sess.proc.poll() is not None:
            raise ValueError("terminal session is not running")
        raw = str(data).encode("utf-8", "replace")
        with sess.lock:
            if sess.closed:
                raise ValueError("terminal session is not running")
            view = memoryview(raw)
            deadline = time.time() + 2.0
            while view:
                try:
                    n = os.write(sess.master, view)
                    view = view[n:]
                except BlockingIOError:
                    if time.time() >= deadline:
                        raise ValueError("terminal input timed out (pty buffer full)")
                    select.select([], [sess.master], [], 0.1)
        return sess.info()

    def resize(self, sid, cols, rows):
        sess = self._get(sid)
        cols = max(10, min(300, int(cols)))
        rows = max(3, min(100, int(rows)))
        with sess.lock:
            if not sess.closed:
                _set_winsize(sess.master, cols, rows)
        return sess.info()

    def kill(self, sid):
        sess = self._get(sid)
        code = sess.proc.poll()
        if code is None:
            try:
                os.killpg(sess.proc.pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                pass
            deadline = time.time() + 1.5
            while sess.proc.poll() is None and time.time() < deadline:
                time.sleep(0.05)
            if sess.proc.poll() is None:
                try:
                    os.killpg(sess.proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    pass
                try:
                    sess.proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    pass
        self._drain(sess)
        info = sess.info()
        with sess.lock:
            self._close_locked(sess)
        with self._lock:
            self._sessions.pop(sid, None)
        info["removed"] = True
        return info
