"""Kyoudai desktop-broker adapter for the locally installed CUA driver.

Transport choice (verified live, cua-driver 0.43.2 at
``~/.local/share/cua-driver/cua-driver``):

* Preferred and default: **MCP stdio JSON-RPC, one ``cua-driver mcp``
  process per tool call**.  Verified commands (read-only, nothing
  actuated on the live desktop, no daemon started/stopped/restarted)::

      cua-driver --version            -> "cua-driver 0.43.2"
      cua-driver status               -> "Cua Driver daemon is not running"
      cua-driver list-tools           -> tool list (see below)
      cua-driver describe <tool>      -> description + JSON input schema
      cua-driver call --help          -> JSON args as positional/stdin

  Then, spawning ``cua-driver mcp`` and sending newline-delimited
  JSON-RPC on stdin -- ``initialize``
  (``{"protocolVersion":"2024-11-05","capabilities":{},
  "clientInfo":{"name":"kyoudai-probe","version":"0"}}``),
  ``notifications/initialized``, then ``tools/call`` -- returned
  ``serverInfo {"name":"cua-driver","version":"0.43.2"}`` and, for
  ``tools/call {"name":"list_windows","arguments":{}}``, a
  ``structuredContent.windows`` list; and for
  ``tools/call {"name":"get_window_state","arguments":
  {"pid":8705,"window_id":46137348,"include_screenshot":false,
  "tree_format":"markdown"}}`` a ``structuredContent`` with
  ``snapshot_id`` (e.g. ``s00000001``), ``window_title`` and a
  ``tree_markdown`` such as::

       - [0] frame "Greeting · OpenCode" [actions=[doDefault,showContextMenu]]
         - [1] panel ... [actions=[doDefault,showContextMenu]]
              - [7] document web "" [actions=[doDefault,showContextMenu]]

  On Linux bare ``cua-driver mcp`` owns its runtime directly and shuts
  down on stdin EOF (verified exit code 0), so a per-call process
  needs no pre-running daemon and leaves nothing behind.
* CLI ``call`` (``cua-driver call <tool> [<json-args>]``) was *not*
  chosen as the default transport: it requires an already-running
  daemon (``serve``).  With no daemon running it answers
  "Cua Driver daemon is not running on ... Start it first with:
  cua-driver serve ..." -- and this adapter must not start/manage a
  daemon in v1.

Tools used: ``list_windows``, ``list_apps``, ``get_window_state``
(``tree_format:"markdown"``, ``include_screenshot:false``),
``click`` / ``set_value`` (by ``element_token`` only),
``bring_to_front`` (the ``focus`` verb), ``start_session`` /
``end_session`` / ``list_sessions``, ``get_agent_cursor_state``
(read-only).  ``move_cursor`` is deliberately *not* exposed: its
schema requires numeric ``x``/``y`` (no ref/element form), which the
product law forbids -- the model/kernel never see coordinates, and
broker-side cursor motion by ref does not exist in this driver
version, so v1 skips cursor-motion verbs entirely.

Product law (non-negotiable): the model/kernel only ever hold
adapter-minted refs (``"<epoch>:<row>"`` strings).  ``observe()``
parses the returned Markdown tree, mints refs, and keeps the
ref -> driver ``element_token`` map adapter-side (together with the
pid/window/title a geofence check needs); ``act()`` resolves a ref
server-side and dispatches by ``element_token``.  Raw coordinates,
bounds, frames and screenshots are never requested from the driver
(``include_screenshot:false``) and are stripped from every payload
that leaves this module.  Passing coordinates (or a raw driver
token) to :meth:`CuaDriver.act` is a ``SCHEMA_ERROR`` /
``REF_NOT_FOUND`` and dispatches nothing.  Every actuation checks
the geofence (via ``harnessd.desktop.geofence_allows`` when
importable) and the lease callback *before* any dispatch.

All public methods return ``harnessd.protocol`` ``ok``/``err``
envelopes (augmented with an ``"ok": bool`` key) and never raise.
``probe()`` is the documented exception: it returns its measured
probe dict (with an ``"ok"`` key) and never raises either.
"""

import json
import re
import shutil
import subprocess
import threading
from pathlib import Path

try:  # package import (normal) -------------------------------
    from .protocol import err as _protocol_err
    from .protocol import ok as _protocol_ok
except Exception:  # noqa: BLE001 - direct-module import fallback
    try:
        from harnessd.protocol import err as _protocol_err  # noqa: PLC0415
        from harnessd.protocol import ok as _protocol_ok  # noqa: PLC0415
    except Exception:  # noqa: BLE001 - last-resort local copy of the shape
        def _protocol_ok(summary, artifacts=None, next_actions=None):
            return {"status": "ok", "summary": str(summary),
                    "next_actions": list(next_actions or []),
                    "artifacts": list(artifacts or []), "error": None}

        def _protocol_err(code, message, safe_retry=False):
            return {"status": "error", "summary": str(message),
                    "next_actions": [], "artifacts": [],
                    "error": {"code": code, "message": str(message),
                              "safe_retry": bool(safe_retry),
                              "stop_condition": None}}

try:
    from .desktop import geofence_allows as _desktop_geofence_allows
except Exception:  # noqa: BLE001 - reuse when importable, else local copy
    _desktop_geofence_allows = None

__all__ = ["CuaDriver", "MAX_ELEMENTS"]

MAX_ELEMENTS = 500

_DEFAULT_BINARY = Path.home() / ".local" / "share" / "cua-driver" / "cua-driver"

# Keys that must never leave this adapter (coordinates / pixels / images).
_COORD_KEYS = {
    "x", "y", "from_x", "from_y", "to_x", "to_y", "bounds", "frame",
    "window_bounds", "screenshot_frame", "element_frame", "position",
    "width", "height", "screenshot", "image", "screenshot_file_path",
    "coordinate_frame",
}
_COORD_ARG_KEYS = _COORD_KEYS | {"element_token", "token", "coordinates"}

_VERBS = ("click", "set_value", "focus")

# AT-SPI role names that may contain a space ("push button",
# "document web", ...), longest first so prefix matching is unambiguous.
_KNOWN_ROLES = sorted(
    [
        "push button", "document web", "check box", "radio button",
        "list item", "menu item", "tree item", "toggle button",
        "color chooser", "date editor", "font chooser", "input method",
        "page tab", "page tab list", "password text", "progress bar",
        "radio menu item", "scroll bar", "spin button", "table cell",
        "table column header", "table row header", "text view",
        "tool bar", "tool tip", "check menu item", "separator",
        "frame", "window", "dialog", "panel", "label", "text", "entry",
        "list", "table", "tree", "menu", "image", "slider", "link",
        "document", "canvas", "icon", "calendar", "combo box",
        "file chooser", "filler", "layered pane", "option pane",
        "split pane", "scroll pane", "viewport", "button", "unknown",
    ],
    key=len, reverse=True,
)

_ROW_RE = re.compile(r"^\s*(?:[-+~]\s*)?\[(\d+)\]\s+(.*)$")
_SNAPSHOT_RE = re.compile(r"\bs(\d|[0-9a-fA-F]){8}\b")
_SNAPSHOT_ID_RE = re.compile(r"snapshot_id=(s[0-9a-fA-F]+)")


def _geofence_allows(title, geofence):
    """Local copy of desktop.geofence_allows semantics (when unavailable)."""
    if _desktop_geofence_allows is not None:
        return _desktop_geofence_allows(title, geofence)
    try:
        if not geofence:
            return True
        if isinstance(geofence, str):
            geofence = [geofence]
        haystack = "" if title is None else str(title).lower()
        seen = False
        for needle in geofence:
            if needle is None or str(needle) == "":
                continue
            seen = True
            if str(needle).lower() in haystack:
                return True
        return not seen
    except Exception:  # noqa: BLE001 - a malformed geofence denies
        return False


def _ok(summary, **extra):
    env = _protocol_ok(summary)
    env["ok"] = True
    env.update(extra)
    return env


def _err(code, message, safe_retry=False):
    env = _protocol_err(code, message, safe_retry=safe_retry)
    env["ok"] = False
    return env


def _strip_coords(obj):
    """Recursively drop coordinate/pixel/screenshot keys. Never raises."""
    try:
        if isinstance(obj, dict):
            return {k: _strip_coords(v) for k, v in obj.items()
                    if not (isinstance(k, str) and k.lower() in _COORD_KEYS)}
        if isinstance(obj, (list, tuple)):
            return [_strip_coords(v) for v in obj]
        return obj
    except Exception:  # noqa: BLE001
        return obj


def _as_text(value):
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value if isinstance(value, str) else str(value)


def _parse_row(rest):
    """Parse the rest of a markdown row into (role, name). Never raises."""
    rest = rest.strip()
    # Drop the trailing "[actions=[...]]" suffix (nested brackets).
    m = re.search(r"\s*\[actions=", rest)
    if m:
        rest = rest[:m.start()].rstrip()
    lower = rest.lower()
    role, remainder = None, ""
    for known in _KNOWN_ROLES:
        if lower == known or lower.startswith(known + " ") or \
                lower.startswith(known + "\t"):
            role = known
            remainder = rest[len(known):].strip()
            break
    if role is None:
        parts = rest.split(None, 1)
        role = parts[0] if parts else ""
        remainder = parts[1].strip() if len(parts) > 1 else ""
    name = ""
    if remainder.startswith('"'):
        qm = re.match(r'"((?:[^"\\]|\\.)*)"', remainder)
        if qm:
            name = qm.group(1).replace('\\"', '"').replace("\\\\", "\\")
        else:
            name = remainder.strip('"')
    elif remainder:
        name = remainder
        if " [" in name:  # generic trailing "[...]" annotation
            name = name.split(" [", 1)[0].strip()
        name = name.strip().strip('"')
    return role, name


def _find_snapshot_id(payload, text):
    for candidate in (payload.get("snapshot_id") if isinstance(payload, dict) else None,
                      _SNAPSHOT_ID_RE.search(text or "").group(1)
                      if _SNAPSHOT_ID_RE.search(text or "") else None):
        if candidate:
            return str(candidate)
    m = re.search(r"\b(s[0-9a-fA-F]{8}):\d+\b", text or "")
    return m.group(1) if m else None


def _resolve_binary(explicit):
    """explicit > ~/.local/share/cua-driver/cua-driver > shutil.which."""
    if explicit:
        return str(explicit)
    try:
        if _DEFAULT_BINARY.is_file():
            return str(_DEFAULT_BINARY)
    except Exception:  # noqa: BLE001
        pass
    try:
        found = shutil.which("cua-driver")
    except Exception:  # noqa: BLE001
        found = None
    return str(found) if found else str(_DEFAULT_BINARY)


class CuaDriver:
    """Broker-side adapter over the CUA driver's MCP tools.

    ``CuaDriver(binary=None, transport=None, *, geofence=None,
    lease_check=None, session=None, timeout=30.0, max_elements=500)``

    * ``binary``: explicit driver path; resolution order is explicit >
      ``~/.local/share/cua-driver/cua-driver`` > ``shutil.which``.
    * ``transport``: injectable ``call_tool(name, args) -> dict``
      callable (tests).  Default: per-call MCP stdio process
      (see module docstring).  The returned dict may be a bare tool
      payload, an MCP ``tools/call`` result
      (``{"structuredContent": ..., "content": [...]}``), or a
      JSON-RPC envelope wrapping one -- all are unwrapped here.
    * ``geofence``: ``None`` (no restriction), a list/str of title
      substrings (case-insensitive, via ``desktop.geofence_allows``),
      or a callable ``title -> bool``.  Deny = ``GEOFENCE_DENIED``,
      no dispatch.  A callable that raises denies (fail closed).
    * ``lease_check`` (alias ``lease_callback``): callable returning
      truthy to allow actuation; falsy/raising denies with
      ``LEASE_DENIED`` (fail closed).  ``None`` = no lease check.
    * ``session``: optional public session label stored for later
      calls (set/overwritten by :meth:`start_session`).
    """

    def __init__(self, binary=None, transport=None, *, geofence=None,
                 lease_check=None, lease_callback=None, session=None,
                 timeout=30.0, max_elements=MAX_ELEMENTS):
        self.binary = _resolve_binary(binary)
        self._explicit_binary = binary
        self._transport = transport
        self._transport_injected = transport is not None
        self._geofence = geofence
        self._lease_check = lease_callback if lease_callback is not None \
            else lease_check
        self._session = session
        try:
            _t = float(timeout) if timeout else 30.0
            # Negative/huge timeouts are config bugs: clamp to sane range
            # (timeout=-1 previously meant "wait forever" downstream).
            self._timeout = max(0.1, min(_t, 300.0))
        except Exception:  # noqa: BLE001
            self._timeout = 30.0
        try:
            cap = int(max_elements)
        except Exception:  # noqa: BLE001
            cap = MAX_ELEMENTS
        self._max_elements = max(1, min(cap, MAX_ELEMENTS))
        self._epoch = 0
        self._refs = {}          # ref -> internal record (token stays here)
        self._window_titles = {}  # (pid, window_id) -> title
        self._last = {}           # pid/window_id/title of last observe
        self._lock = threading.Lock()

    # -- transport ---------------------------------------------------------

    def _default_transport(self, name, args):
        """One ``cua-driver mcp`` process per call (verified transport)."""
        binary = self.binary
        if not binary or not Path(binary).is_file():
            raise FileNotFoundError(f"cua-driver binary not found: {binary!r}")
        messages = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                        "clientInfo": {"name": "kyoudai-cua-driver",
                                       "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
             "params": {"name": name, "arguments": dict(args or {})}},
        ]
        payload_in = "\n".join(json.dumps(m) for m in messages) + "\n"
        proc = subprocess.run(
            [binary, "mcp"], input=payload_in, capture_output=True,
            text=True, timeout=self._timeout)
        for line in _as_text(getattr(proc, "stdout", "")).splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except Exception:  # noqa: BLE001 - skip non-JSON log lines
                continue
            if isinstance(msg, dict) and msg.get("id") == 2:
                if isinstance(msg.get("result"), dict):
                    return msg["result"]
                if isinstance(msg.get("error"), dict):
                    raise RuntimeError(
                        f"MCP error calling {name}: {msg['error']}")
                raise RuntimeError(f"MCP response for {name} had no result")
        detail = _as_text(getattr(proc, "stderr", "")).strip()
        raise RuntimeError(
            f"MCP call to {name} produced no response (rc="
            f"{getattr(proc, 'returncode', None)})"
            + (f": {detail[:300]}" if detail else ""))

    def _call_tool(self, name, args):
        """Dispatch via transport; return (payload|None, error_env|None)."""
        try:
            transport = self._transport or self._default_transport
            result = transport(name, dict(args or {}))
        except Exception as exc:  # noqa: BLE001 - transport failures report
            return None, _err(
                "CUA_TRANSPORT_ERROR",
                f"cua-driver transport failed calling {name}: "
                f"{type(exc).__name__}: {exc}", safe_retry=True)
        payload, is_error = self._unwrap(result)
        if is_error:
            msg = ""
            if isinstance(payload, dict):
                msg = str(payload.get("_text") or payload.get("error") or "")
            return None, _err(
                "CUA_TOOL_ERROR",
                f"cua-driver tool {name} failed"
                + (f": {msg}" if msg else ""))
        return payload, None

    @staticmethod
    def _unwrap(result):
        """Normalize bare/MCP/JSON-RPC results to (payload, is_error)."""
        is_error = False
        if isinstance(result, str):
            return {"_text": result}, False
        if isinstance(result, (list, tuple)):
            return {"items": list(result)}, False
        if not isinstance(result, dict):
            return {"_text": str(result)}, False
        cur = result
        if isinstance(cur.get("result"), dict) and "jsonrpc" in cur:
            cur = cur["result"]
        if cur.get("isError") is True:
            is_error = True
        texts = []
        content = cur.get("content")
        if isinstance(content, list):
            for block in content:
                if isinstance(block, dict) and block.get("type") == "text":
                    texts.append(_as_text(block.get("text")))
        structured = cur.get("structuredContent")
        if isinstance(structured, dict):
            payload = dict(structured)
            if texts:
                payload.setdefault("_text", "\n".join(texts))
            return payload, is_error
        if isinstance(cur.get("error"), dict) and content is None and \
                "structuredContent" not in cur and "tree_markdown" not in cur \
                and "_text" not in cur and "windows" not in cur \
                and "apps" not in cur and "elements" not in cur:
            # A bare {"error": {...}} from a fake transport means failure
            # only when it looks like an envelope, not a tool payload.
            err_obj = cur["error"]
            if isinstance(err_obj, dict) and ("code" in err_obj or
                                              "message" in err_obj):
                payload = {"_text": str(err_obj.get("message", ""))}
                return payload, True
        payload = dict(cur)
        if texts and "_text" not in payload:
            payload["_text"] = "\n".join(texts)
        return payload, is_error

    def _with_session(self, args):
        args = dict(args or {})
        if self._session and "session" not in args:
            args["session"] = self._session
        return args

    # -- probe -------------------------------------------------------------

    def _run_quiet(self, argv, timeout=5.0):
        try:
            proc = subprocess.run(argv, capture_output=True, text=True,
                                  timeout=timeout)
            return getattr(proc, "returncode", None), \
                _as_text(getattr(proc, "stdout", "")), \
                _as_text(getattr(proc, "stderr", ""))
        except Exception:  # noqa: BLE001
            return None, "", ""

    def probe(self):
        """Measured capability probe. Never raises.

        Returns ``{"installed", "version", "daemon_running",
        "tools_count", "mcp_available", "error", "ok"}``.
        """
        result = {"installed": False, "version": None,
                  "daemon_running": False, "tools_count": None,
                  "mcp_available": False, "error": None, "ok": False}
        try:
            binary = self.binary
            installed = bool(binary) and Path(binary).is_file()
            result["installed"] = installed
            if not installed:
                if self._transport_injected:
                    result["mcp_available"] = True
                    result["error"] = (
                        f"cua-driver binary not found at {binary!r} "
                        "(injected transport available)")
                else:
                    result["error"] = \
                        f"cua-driver binary not found at {binary!r}"
                return result
            errors = []
            rc, out, _ = self._run_quiet([binary, "--version"])
            m = re.search(r"(\d+\.\d+\.\d+)", out or "")
            result["version"] = m.group(1) if m else (
                (out or "").strip().splitlines()[0] if (out or "").strip()
                else None)
            if rc != 0:
                errors.append(f"--version failed (rc={rc})")
            rc, out, err_text = self._run_quiet([binary, "status"])
            # NOTE: `status` prints "daemon is not running" to *stderr*
            # (rc=1) when down -- parse both streams.
            low = ((out or "") + (err_text or "")).lower()
            result["daemon_running"] = bool(
                rc == 0 and "running" in low and "not running" not in low)
            # `status` exits rc=1 with "not running" text when the daemon
            # is down -- that is a valid measurement, not a probe error.
            if rc != 0 and "not running" not in low:
                errors.append(f"status failed (rc={rc})")
            rc, out, _ = self._run_quiet([binary, "list-tools"], timeout=10.0)
            if rc == 0:
                result["tools_count"] = sum(
                    1 for line in (out or "").splitlines()
                    if re.match(r"^[a-z][a-z0-9_]*:", line))
            else:
                errors.append(f"list-tools failed (rc={rc})")
            if self._transport_injected:
                result["mcp_available"] = True
            else:
                rc, out, _ = self._run_quiet([binary, "mcp", "--help"])
                result["mcp_available"] = bool(
                    rc == 0 and "stdio" in (out or "").lower())
                if rc != 0:
                    errors.append(f"mcp --help failed (rc={rc})")
            if errors:
                result["error"] = "; ".join(errors)
            result["ok"] = True
            return result
        except Exception as exc:  # noqa: BLE001 - probe reports, never raises
            result["error"] = f"probe failed: {type(exc).__name__}: {exc}"
            result["ok"] = False
            return result

    # -- observation ---------------------------------------------------------

    def observe(self, pid_or_window=None, window_id=None, pid=None, **kw):
        """Observe a window's AT-SPI tree; mint epoch refs. Never raises.

        ``pid_or_window``: an int pid, a window dict (as returned by
        :meth:`list_windows`), or ``None`` with ``pid=``/``window_id=``
        kwargs.  Returns a ``protocol.ok`` envelope augmented with
        ``{"epoch", "elements": [{"ref", "role", "name", "token"}],
        "source": "cua-driver"}`` (capped at 500 elements).  The
        driver is always asked for ``include_screenshot: false``.
        """
        try:
            return self._observe_inner(pid_or_window, window_id, pid, kw)
        except Exception as exc:  # noqa: BLE001
            return _err("CUA_ERROR",
                        f"observe failed: {type(exc).__name__}: {exc}",
                        safe_retry=True)

    def _observe_inner(self, pid_or_window, window_id, pid, kw):
        eff_pid, eff_window = pid, window_id
        title_hint = ""
        if isinstance(pid_or_window, dict):
            eff_pid = eff_pid if eff_pid is not None else \
                pid_or_window.get("pid")
            eff_window = eff_window if eff_window is not None else \
                pid_or_window.get("window_id")
            title_hint = _as_text(pid_or_window.get("title"))
        elif pid_or_window is not None:
            if eff_pid is None:
                try:
                    eff_pid = int(pid_or_window)
                except Exception:  # noqa: BLE001
                    return _err(
                        "SCHEMA_ERROR",
                        "observe requires an int pid, a window dict, "
                        "or pid=/window_id= kwargs")
        if kw.get("window") is not None and eff_pid is None:
            return self._observe_inner(kw.pop("window"), eff_window,
                                       eff_pid, kw)
        if eff_pid is None:
            return _err("SCHEMA_ERROR",
                        "observe requires a pid (int pid, window dict, "
                        "or pid=...)")
        try:
            eff_pid = int(eff_pid)
        except Exception:  # noqa: BLE001
            return _err("SCHEMA_ERROR", f"observe pid is not an int: {eff_pid!r}")
        if eff_window is not None:
            try:
                eff_window = int(eff_window)
            except Exception:  # noqa: BLE001
                return _err("SCHEMA_ERROR",
                            f"observe window_id is not an int: {eff_window!r}")

        args = {"pid": eff_pid, "include_screenshot": False,
                "tree_format": "markdown",
                "max_elements": self._max_elements,
                "timeout_ms": 5000}
        if eff_window is not None:
            args["window_id"] = eff_window
        args = self._with_session(args)
        payload, error_env = self._call_tool("get_window_state", args)
        if error_env is not None:
            return error_env
        if not isinstance(payload, dict):
            payload = {"_text": _as_text(payload)}
        # Adopt the window the driver actually walked when the caller
        # only named a pid (its window_id is needed later by `focus`).
        if eff_window is None and payload.get("window_id") is not None:
            try:
                eff_window = int(payload["window_id"])
            except Exception:  # noqa: BLE001
                pass

        text = _as_text(payload.get("tree_markdown") or
                        payload.get("markdown") or payload.get("_text") or "")
        snapshot_id = _find_snapshot_id(payload, text)
        elements_rows = []  # (row, role, name, token)
        raw_elements = payload.get("elements")
        if isinstance(raw_elements, list) and raw_elements:
            for idx, el in enumerate(raw_elements[: self._max_elements]):
                if not isinstance(el, dict):
                    continue
                token = _as_text(el.get("element_token") or
                                 el.get("token") or "")
                if not token:
                    row = el.get("index", idx)
                    token = f"{snapshot_id or 's00000000'}:{row}"
                else:
                    row = token.rsplit(":", 1)[-1]
                    try:
                        row = int(row)
                    except Exception:  # noqa: BLE001
                        row = idx
                role = _as_text(el.get("role") or el.get("type") or "")
                name = _as_text(el.get("label") or el.get("name") or "")
                elements_rows.append((row, role, name, token))
        else:
            for line in text.splitlines():
                m = _ROW_RE.match(line)
                if not m:
                    continue
                try:
                    row = int(m.group(1))
                except Exception:  # noqa: BLE001
                    continue
                role, name = _parse_row(m.group(2))
                # None = no snapshot_id found; filled in below with the
                # adapter epoch once the epoch is minted.
                token = f"{snapshot_id}:{row}" if snapshot_id else None
                elements_rows.append((row, role, name, token))
                if len(elements_rows) >= self._max_elements:
                    break

        title = _as_text(payload.get("window_title") or
                         payload.get("title") or title_hint)
        if not title:
            for _row, role, name, _tok in elements_rows:
                if role in ("frame", "window", "dialog") and name:
                    title = name
                    break

        with self._lock:
            self._epoch += 1
            epoch = self._epoch
            snap = snapshot_id or f"s{epoch:08x}"
            window_key = (eff_pid, eff_window)
            # A fresh snapshot supersedes this window's earlier refs —
            # including refs minted before window_id was known
            # (key (pid, None)) or after it became known ((pid, wid)).
            for stale in [r for r, rec in self._refs.items()
                          if rec.get("window_key") == window_key
                          or (rec.get("pid") == eff_pid
                              and (rec.get("window_id") is None
                                   or eff_window is None))]:
                del self._refs[stale]
            elements = []
            for row, role, name, token in elements_rows:
                if not token:
                    token = f"{snap}:{row}"
                ref = f"{epoch}:{row}"
                self._refs[ref] = {
                    "token": token, "pid": eff_pid,
                    "window_id": eff_window, "title": title,
                    "role": role, "name": name, "epoch": epoch,
                    "window_key": window_key,
                }
                # Raw driver tokens NEVER leave the adapter: a caller
                # holding one could bypass geofence/lease/ledger checks
                # by driving the CUA driver directly. Refs only.
                elements.append({"ref": ref, "role": role, "name": name})
            if eff_window is not None:
                self._window_titles[window_key] = title
            self._last = {"pid": eff_pid, "window_id": eff_window,
                          "title": title}
        env = _ok(f"observed {len(elements)} elements (epoch {epoch})",
                  next_actions=["act by ref, e.g. " +
                                (elements[0]["ref"] if elements else "none")])
        env.update({"epoch": epoch, "elements": elements,
                    "source": "cua-driver"})
        return env

    # -- actuation -----------------------------------------------------------

    def _geofence_denied(self, title, override):
        """Return a deny message, or None when allowed. Fail closed."""
        geofence = self._geofence if override is _SENTINEL else override
        if geofence is None:
            return None
        try:
            if callable(geofence):
                allowed = bool(geofence(title or ""))
            else:
                allowed = _geofence_allows(title or "", geofence)
        except Exception:  # noqa: BLE001 - fail closed
            return f"geofence check failed for title {title!r}"
        return None if allowed else f"geofence deny: {title}"

    def _lease_denied(self, override):
        check = self._lease_check if override is _SENTINEL else override
        if check is None:
            return None
        try:
            if callable(check):
                result = check()
            elif hasattr(check, "lease"):
                result = check.lease()
            else:
                result = check
        except Exception as exc:  # noqa: BLE001 - fail closed
            return f"lease check failed: {type(exc).__name__}: {exc}"
        if isinstance(result, dict):
            allowed = bool(result.get("allowed", True)) if "allowed" in result \
                else bool(result)
        else:
            allowed = bool(result)
        return None if allowed else "lease held by another owner"

    def act(self, ref, verb, value=None, **kw):
        """Act on an observed ref. Verbs: click|set_value|focus. Never raises.

        Coordinates are never accepted: ``x``/``y``/bounds/frame/token
        keys in ``kw``/``value``, a coordinate tuple as ``ref``, or a
        raw driver token as ``ref`` are rejected without dispatch.
        Geofence (on the tracked window title) and lease are checked
        before dispatch.  ``focus`` maps to ``bring_to_front``.
        Optional ``geofence=``/``lease_check=`` kwargs override the
        constructor settings for this call.
        """
        try:
            return self._act_inner(ref, verb, value, kw)
        except Exception as exc:  # noqa: BLE001
            return _err("CUA_ERROR",
                        f"act failed: {type(exc).__name__}: {exc}",
                        safe_retry=True)

    def _act_inner(self, ref, verb, value, kw):
        # Policy overrides are constructor-level only: a per-call
        # geofence=/lease_check= (incl. None to disable) would let any
        # caller waive the broker's checks. Reject without dispatch.
        if any(k in kw for k in ("geofence", "lease_check", "lease_callback")):
            return _err("SCHEMA_ERROR",
                        "per-call geofence/lease overrides are not accepted")
        kw = {k: v for k, v in kw.items()
              if k not in ("geofence", "lease_check", "lease_callback")}
        # --- coordinate / raw-token rejection (no dispatch) -------------
        coord_hits = [k for k in kw if isinstance(k, str) and
                      k.lower() in _COORD_ARG_KEYS]
        if isinstance(value, dict):
            coord_hits += [k for k in value if isinstance(k, str) and
                           k.lower() in _COORD_ARG_KEYS]
        if isinstance(ref, (list, tuple)):
            return _err("SCHEMA_ERROR",
                        "coordinate refs are not accepted; act by ref")
        if isinstance(ref, dict):
            dict_hits = [k for k in ref if isinstance(k, str) and
                         k.lower() in _COORD_KEYS]
            if dict_hits:
                return _err("SCHEMA_ERROR",
                            f"coordinate arguments are not accepted: "
                            f"{sorted(set(dict_hits))}")
            ref = ref.get("ref")
        if coord_hits:
            return _err("SCHEMA_ERROR",
                        f"coordinate/token arguments are not accepted: "
                        f"{sorted(set(coord_hits))}; act by ref only")
        if not isinstance(ref, str) or not ref:
            return _err("SCHEMA_ERROR", "act requires a ref string")
        if verb not in _VERBS:
            return _err("SCHEMA_ERROR",
                        f"unknown verb {verb!r}; expected one of {_VERBS}")
        if verb == "set_value" and value is None:
            return _err("SCHEMA_ERROR", "set_value requires a value")

        with self._lock:
            record = dict(self._refs.get(ref) or {})
        if not record:
            return _err("REF_NOT_FOUND",
                        f"unknown or stale ref {ref!r}; observe again",
                        safe_retry=True)

        # --- geofence + lease BEFORE any dispatch -----------------------
        title = record.get("title") or self._window_titles.get(
            record.get("window_key"), "") or ""
        deny = self._geofence_denied(title, _SENTINEL)
        if deny:
            return _err("GEOFENCE_DENIED", deny)
        deny = self._lease_denied(_SENTINEL)
        if deny:
            return _err("LEASE_DENIED", deny)

        # Re-check the ref is still live right before dispatch (it may
        # have been superseded by a re-observe since the copy above).
        with self._lock:
            _live = self._refs.get(ref)
        if not _live or _live.get("token") != record.get("token"):
            return _err("REF_NOT_FOUND",
                        f"ref {ref!r} superseded; observe again",
                        safe_retry=True)
        token = record.get("token", "")
        pid, window_id = record.get("pid"), record.get("window_id")
        if verb == "click":
            tool = "click"
            args = {"element_token": token}
            if pid is not None:
                args["pid"] = pid
            if window_id is not None:
                args["window_id"] = window_id
        elif verb == "set_value":
            tool = "set_value"
            args = {"element_token": token, "value": str(value)}
            if pid is not None:
                args["pid"] = pid
            if window_id is not None:
                args["window_id"] = window_id
        else:  # focus -> bring_to_front (pid + window from observe)
            if pid is None:
                return _err("SCHEMA_ERROR",
                            "focus requires the window pid from observe")
            tool = "bring_to_front"
            args = {"pid": pid}
            if window_id is not None:
                args["window_id"] = window_id
        args = self._with_session(args)
        _payload, error_env = self._call_tool(tool, args)
        if error_env is not None:
            return error_env
        label = _as_text(record.get("name") or record.get("role") or ref)
        env = _ok(f"{verb} ok on {label!r}")
        env.update({"ref": ref, "verb": verb,
                    "element": {"role": record.get("role", ""),
                                "name": record.get("name", "")}})
        return env

    # -- read-only passthroughs ------------------------------------------------

    @staticmethod
    def _sanitize_window(win):
        if not isinstance(win, dict):
            return None
        keep = {}
        for key in ("pid", "window_id", "title", "app_name",
                    "is_on_screen", "z_index"):
            if key in win:
                keep[key] = win[key]
        return keep

    def list_windows(self, app=None, pid=None, **kw):
        """Sanitized ``list_windows`` passthrough. Never raises."""
        try:
            args = {}
            if app is not None:
                args["app"] = str(app)
            if pid is not None:
                try:
                    args["pid"] = int(pid)
                except Exception:  # noqa: BLE001
                    return _err("SCHEMA_ERROR", f"pid is not an int: {pid!r}")
            args = self._with_session(args)
            payload, error_env = self._call_tool("list_windows", args)
            if error_env is not None:
                return error_env
            windows = []
            raw = payload.get("windows") if isinstance(payload, dict) else None
            if isinstance(raw, list):
                for win in raw[:100]:
                    clean = self._sanitize_window(win)
                    if clean is not None:
                        windows.append(clean)
            else:
                text = _as_text(payload.get("_text") if isinstance(payload, dict)
                                else payload)
                for line in text.splitlines():
                    m = re.search(
                        r'window_id=(\d+)\s+pid=(\d+)\s+"((?:[^"\\]|\\.)*)"',
                        line)
                    if m:
                        windows.append({
                            "window_id": int(m.group(1)),
                            "pid": int(m.group(2)),
                            "title": m.group(3).replace('\\"', '"')})
                    if len(windows) >= 100:
                        break
            with self._lock:
                for win in windows:
                    if win.get("pid") is not None and \
                            win.get("window_id") is not None and win.get("title"):
                        self._window_titles[(win["pid"], win["window_id"])] = \
                            win["title"]
            env = _ok(f"found {len(windows)} windows")
            env.update({"windows": windows, "count": len(windows),
                        "source": "cua-driver"})
            return env
        except Exception as exc:  # noqa: BLE001
            return _err("CUA_ERROR",
                        f"list_windows failed: {type(exc).__name__}: {exc}",
                        safe_retry=True)

    def list_apps(self, **kw):
        """Sanitized ``list_apps`` passthrough (capped at 200). Never raises."""
        try:
            args = self._with_session({})
            payload, error_env = self._call_tool("list_apps", args)
            if error_env is not None:
                return error_env
            apps, truncated = [], False
            raw = payload.get("apps") if isinstance(payload, dict) else None
            if isinstance(raw, list):
                truncated = len(raw) > 200
                for app in raw[:200]:
                    if not isinstance(app, dict):
                        continue
                    clean = {}
                    for key in ("name", "pid", "running", "active", "kind",
                                "bundle_id"):
                        if key in app:
                            clean[key] = app[key]
                    wins = app.get("windows")
                    if isinstance(wins, list):
                        clean["windows"] = [
                            w for w in (self._sanitize_window(x)
                                        for x in wins[:100]) if w is not None]
                    apps.append(clean)
            else:
                text = _as_text(payload.get("_text") if isinstance(payload, dict)
                                else payload)
                for line in text.splitlines():
                    m = re.match(r"^-\s+(.+?)\s+\(pid\s+(\d+)\)\s*$", line.strip())
                    if m:
                        apps.append({"name": m.group(1),
                                     "pid": int(m.group(2)), "running": True})
                    if len(apps) >= 200:
                        truncated = True
                        break
            env = _ok(f"found {len(apps)} apps")
            env.update({"apps": apps, "count": len(apps),
                        "truncated": truncated, "source": "cua-driver"})
            return env
        except Exception as exc:  # noqa: BLE001
            return _err("CUA_ERROR",
                        f"list_apps failed: {type(exc).__name__}: {exc}",
                        safe_retry=True)

    def cursor_state(self, session=None, **kw):
        """Read-only ``get_agent_cursor_state`` passthrough, coords stripped.

        Cursor *motion* is not exposed in v1 (``move_cursor`` requires
        numeric x/y in this driver version -- see module docstring).
        The tool requires a session label: pass ``session=`` or call
        :meth:`start_session` first.
        """
        try:
            label = session or kw.get("session") or self._session
            if not label:
                return _err("SCHEMA_ERROR",
                            "cursor_state requires a session label "
                            "(pass session= or start_session() first)")
            payload, error_env = self._call_tool(
                "get_agent_cursor_state", {"session": label})
            if error_env is not None:
                return error_env
            clean = _strip_coords(payload) if isinstance(payload, dict) \
                else {"value": _strip_coords(payload)}
            env = _ok("agent cursor state")
            env["cursor"] = clean
            if isinstance(clean, dict):
                for key, val in clean.items():
                    env.setdefault(key, val)
            return env
        except Exception as exc:  # noqa: BLE001
            return _err("CUA_ERROR",
                        f"cursor_state failed: {type(exc).__name__}: {exc}",
                        safe_retry=True)

    # -- session management ----------------------------------------------------

    def start_session(self, session=None, **kw):
        """Start (or reuse) a driver session. Lease-checked. Never raises."""
        try:
            if any(k in kw for k in ("geofence", "lease_check", "lease_callback")):
                return _err("SCHEMA_ERROR",
                            "per-call geofence/lease overrides are not accepted")
            deny = self._lease_denied(_SENTINEL)
            if deny:
                return _err("LEASE_DENIED", deny)
            label = _as_text(session or kw.get("session") or
                             self._session or "kyoudai")
            payload, error_env = self._call_tool(
                "start_session", {"session": label})
            if error_env is not None:
                return error_env
            self._session = label
            env = _ok(f"session {label!r} started")
            env.update({"session": label})
            if isinstance(payload, dict) and payload:
                env["detail"] = _strip_coords(payload)
            return env
        except Exception as exc:  # noqa: BLE001
            return _err("CUA_ERROR",
                        f"start_session failed: {type(exc).__name__}: {exc}",
                        safe_retry=True)

    def end_session(self, session_id=None, **kw):
        """End a driver session. Lease-checked. Never raises."""
        try:
            if any(k in kw for k in ("geofence", "lease_check", "lease_callback")):
                return _err("SCHEMA_ERROR",
                            "per-call geofence/lease overrides are not accepted")
            deny = self._lease_denied(_SENTINEL)
            if deny:
                return _err("LEASE_DENIED", deny)
            label = session_id if session_id is not None else \
                kw.get("session", self._session)
            args = {}
            if label:
                args["session"] = _as_text(label)
            payload, error_env = self._call_tool("end_session", args)
            if error_env is not None:
                return error_env
            if label and _as_text(label) == self._session:
                self._session = None
            env = _ok(f"session {label!r} ended" if label else "session ended")
            env.update({"session": _as_text(label) if label else None})
            if isinstance(payload, dict) and payload:
                env["detail"] = _strip_coords(payload)
            return env
        except Exception as exc:  # noqa: BLE001
            return _err("CUA_ERROR",
                        f"end_session failed: {type(exc).__name__}: {exc}",
                        safe_retry=True)

    def list_sessions(self, **kw):
        """Read-only ``list_sessions`` passthrough. Never raises."""
        try:
            payload, error_env = self._call_tool("list_sessions", {})
            if error_env is not None:
                return error_env
            clean = _strip_coords(payload) if isinstance(payload, dict) \
                else {"value": _strip_coords(payload)}
            env = _ok("sessions listed")
            env["sessions"] = clean
            return env
        except Exception as exc:  # noqa: BLE001
            return _err("CUA_ERROR",
                        f"list_sessions failed: {type(exc).__name__}: {exc}",
                        safe_retry=True)


_SENTINEL = object()
