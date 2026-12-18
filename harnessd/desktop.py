"""Desktop perception for the pilot: AT-SPI / window metadata only.

Hard rule: metadata only -- no image capture of any kind. Perception is
limited to accessibility-tree availability (AT-SPI, via pyatspi or the
a11y D-Bus) and X11 window metadata (wmctrl/xdotool). Every entry point
reports instead of raising, so the pilot can degrade gracefully on
headless or Wayland-only sessions.

Stdlib only. ``shutil.which``, ``subprocess.run`` and ``os.environ`` are
called through their modules so tests can patch them hermetically.
``pyatspi`` itself is imported lazily inside :func:`_pyatspi` (patchable
either as ``desktop._pyatspi`` or via ``sys.modules`` injection).
"""
import os
import shutil
import subprocess

__all__ = [
    "probe", "window_list", "observe",
    "geofence_allows", "act", "APP_ADAPTERS", "probe_adapters",
    "find_elements", "act_element",
]

# Optional-dependency handle, re-probed lazily by _pyatspi(). Tests may
# also patch this attribute directly with a fake module.
pyatspi = None

_GDBUS_ATSPI_CMD = [
    "gdbus", "call", "--session",
    "--dest", "org.a11y.Bus",
    "--object-path", "/org/a11y/bus",
    "--method", "org.freedesktop.DBus.Properties.Get",
    "org.a11y.Bus", "Address",
]

# Spec-fixed degraded reason for the window-metadata fallback mode.
_DEGRADED_METADATA_ONLY = "AT-SPI unavailable; window metadata only"

_WINDOW_ROLE_TOKENS = ("frame", "window", "dialog")


def _pyatspi():
    """Return the imported ``pyatspi`` module, or ``None``. Never raises.

    The import happens inside this function so tests can inject a fake
    ``pyatspi`` module via ``sys.modules`` -- or patch this function
    itself as ``desktop._pyatspi``, or patch the module attribute
    ``desktop.pyatspi`` -- without touching real AT-SPI.
    """
    module = globals().get("pyatspi")
    if module is not None:
        return module
    try:
        import pyatspi as _module
    except Exception:  # noqa: BLE001 - absent (or blocked) is a finding
        return None
    return _module


def _as_text(value):
    """Coerce a subprocess stdout/stderr value to str (bytes-safe)."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value if isinstance(value, str) else str(value)


def _detect_atspi():
    """Return (available, how). Never raises."""
    try:
        module = _pyatspi()
    except Exception:  # noqa: BLE001 - a broken probe is "absent"
        module = None
    if module is not None:
        return True, "pyatspi"
    try:
        result = subprocess.run(
            list(_GDBUS_ATSPI_CMD),
            capture_output=True, text=True, timeout=3,
        )
    except Exception:  # noqa: BLE001 - gdbus missing/timeout/etc.
        return False, "none"
    if getattr(result, "returncode", None) == 0 and (
        "unix:" in _as_text(getattr(result, "stdout", ""))
    ):
        return True, "a11y-bus"
    return False, "none"


def _probe_inner():
    atspi, atspi_how = _detect_atspi()

    if os.environ.get("WAYLAND_DISPLAY"):
        display_server = "wayland"
    elif os.environ.get("DISPLAY"):
        display_server = "x11"
    else:
        display_server = "none"

    try:
        wmctrl = bool(shutil.which("wmctrl"))
    except Exception:  # noqa: BLE001 - a broken PATH probe is "absent"
        wmctrl = False
    try:
        xdotool = bool(shutil.which("xdotool"))
    except Exception:  # noqa: BLE001
        xdotool = False
    tools = {"wmctrl": wmctrl, "xdotool": xdotool}
    has_window_tool = wmctrl or xdotool

    if atspi:
        mode = "atspi"
        degraded = []
    elif display_server == "x11" and has_window_tool:
        mode = "window-metadata"
        degraded = [_DEGRADED_METADATA_ONLY]
    else:
        mode = "unavailable"
        degraded = ["AT-SPI unavailable"]
        if display_server == "none":
            degraded.append(
                "no display server (WAYLAND_DISPLAY and DISPLAY unset)"
            )
        elif display_server == "wayland":
            degraded.append(
                "window-metadata tools require X11 "
                "(Wayland display detected)"
            )
        if not has_window_tool:
            degraded.append("no window tools (wmctrl and xdotool not found)")

    return {
        "atspi": atspi,
        "atspi_how": atspi_how,
        "display_server": display_server,
        "tools": tools,
        "degraded": degraded,
        "mode": mode,
    }


def probe():
    """Probe desktop perception capabilities. Never raises.

    Returns {"atspi": bool, "atspi_how": "pyatspi"|"a11y-bus"|"none",
    "display_server": "wayland"|"x11"|"none",
    "tools": {"wmctrl": bool, "xdotool": bool}, "degraded": [str, ...],
    "mode": "atspi"|"window-metadata"|"unavailable"}.
    """
    try:
        return _probe_inner()
    except Exception as exc:  # noqa: BLE001 - probe reports, never raises
        return {
            "atspi": False,
            "atspi_how": "none",
            "display_server": "none",
            "tools": {"wmctrl": False, "xdotool": False},
            "degraded": [f"probe failed: {type(exc).__name__}: {exc}"],
            "mode": "unavailable",
        }


def _parse_wmctrl(text):
    """Parse `wmctrl -l` output: '<id> <desktop> <title...>' per line."""
    windows = []
    for line in text.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 2:
            continue
        try:
            desktop = int(parts[1])
        except (TypeError, ValueError):
            desktop = None
        windows.append({
            "id": parts[0],
            "title": parts[2] if len(parts) > 2 else "",
            "desktop": desktop,
        })
    return windows


def _window_list_inner():
    errors = []

    try:
        has_wmctrl = bool(shutil.which("wmctrl"))
    except Exception as exc:  # noqa: BLE001
        has_wmctrl = False
        errors.append(f"wmctrl lookup failed: {type(exc).__name__}: {exc}")

    if has_wmctrl:
        try:
            result = subprocess.run(
                ["wmctrl", "-l"],
                capture_output=True, text=True, timeout=5,
            )
        except Exception as exc:  # noqa: BLE001 - fall through to xdotool
            errors.append(f"wmctrl -l failed: {type(exc).__name__}: {exc}")
        else:
            if getattr(result, "returncode", None) == 0:
                return {
                    "windows": _parse_wmctrl(
                        _as_text(getattr(result, "stdout", ""))),
                    "source": "wmctrl",
                    "error": None,
                }
            detail = _as_text(getattr(result, "stderr", "")).strip()
            errors.append(
                f"wmctrl -l failed (rc={getattr(result, 'returncode', None)})"
                + (f": {detail}" if detail else "")
            )

    try:
        has_xdotool = bool(shutil.which("xdotool"))
    except Exception as exc:  # noqa: BLE001
        has_xdotool = False
        errors.append(f"xdotool lookup failed: {type(exc).__name__}: {exc}")

    if has_xdotool:
        try:
            result = subprocess.run(
                ["xdotool", "search", "--onlyvisible", "--name", "."],
                capture_output=True, text=True, timeout=5,
            )
        except Exception as exc:  # noqa: BLE001
            errors.append(
                f"xdotool search failed: {type(exc).__name__}: {exc}")
        else:
            if getattr(result, "returncode", None) == 0:
                ids = [
                    line.strip()
                    for line in _as_text(getattr(result, "stdout", "")).splitlines()
                    if line.strip()
                ][:50]
                windows = []
                for wid in ids:
                    title = ""
                    try:
                        named = subprocess.run(
                            ["xdotool", "getwindowname", wid],
                            capture_output=True, text=True, timeout=5,
                        )
                    except Exception:  # noqa: BLE001 - keep the window
                        named = None
                    if named is not None and (
                        getattr(named, "returncode", None) == 0
                    ):
                        title = _as_text(
                            getattr(named, "stdout", "")).strip()
                    windows.append(
                        {"id": wid, "title": title, "desktop": None})
                return {
                    "windows": windows,
                    "source": "xdotool",
                    "error": None,
                }
            detail = _as_text(getattr(result, "stderr", "")).strip()
            errors.append(
                "xdotool search failed "
                f"(rc={getattr(result, 'returncode', None)})"
                + (f": {detail}" if detail else "")
            )

    return {
        "windows": [],
        "source": "none",
        "error": (
            "; ".join(errors) if errors else
            "no window-listing tools available (wmctrl and xdotool not found)"
        ),
    }


def window_list():
    """List windows from metadata tools only. Never raises.

    Returns {"windows": [{"id": str, "title": str,
    "desktop": int|None}, ...], "source": "wmctrl"|"xdotool"|"none",
    "error": str|None}. Prefers ``wmctrl -l``; falls back to
    ``xdotool search`` + ``getwindowname`` (capped at 50 windows).
    5s timeout per call.
    """
    try:
        return _window_list_inner()
    except Exception as exc:  # noqa: BLE001 - report, never raise
        return {
            "windows": [],
            "source": "none",
            "error": f"window_list failed: {type(exc).__name__}: {exc}",
        }


def observe():
    """The pilot's perception payload: probe + windows (metadata only)."""
    return {"probe": probe(), "windows": window_list()}


def geofence_allows(title, geofence):
    """Return True if ``title`` passes ``geofence``. Never raises.

    ``geofence`` is a list of substrings matched case-insensitively;
    when it is non-empty the title must contain at least one of them
    (a ``None`` title therefore fails a non-empty geofence). An
    empty/``None`` geofence allows everything (returns True) -- this
    helper alone imposes no restriction then, so callers decide their
    own policy for that case.
    """
    try:
        if not geofence:
            return True
        if isinstance(geofence, str):
            geofence = [geofence]
        haystack = "" if title is None else str(title).lower()
        seen_needle = False
        for needle in geofence:
            if needle is None:
                continue
            text = str(needle)
            if not text:
                continue
            seen_needle = True
            if text.lower() in haystack:
                return True
        # Only empty/None needles: equivalent to an empty geofence.
        return not seen_needle
    except Exception:  # noqa: BLE001 - a malformed geofence denies (non-empty)
        return False


def _act_inner(action, title_contains, geofence):
    if action != "focus_window":
        return {
            "ok": False, "action": action,
            "error": "unknown action", "window": None,
        }

    listed = window_list()
    if isinstance(listed, dict):
        windows = listed.get("windows") or []
    elif isinstance(listed, (list, tuple)):
        windows = list(listed)
    else:
        windows = []

    needle = "" if title_contains is None else str(title_contains).lower()
    window = None
    for candidate in windows:
        if not isinstance(candidate, dict):
            continue
        title = candidate.get("title") or ""
        if needle in str(title).lower():
            window = candidate
            break
    if window is None:
        return {
            "ok": False, "action": action,
            "error": "window not found", "window": None,
        }

    title = window.get("title") or ""
    # Geofence is checked BEFORE any focus subprocess is invoked. An
    # empty/None geofence imposes no restriction (allow-all).
    if not geofence_allows(title, geofence):
        return {
            "ok": False, "action": action,
            "error": f"geofence deny: {title}", "window": window,
        }

    window_id = window.get("id")
    if window_id is None or str(window_id) == "":
        return {
            "ok": False, "action": action,
            "error": "focus failed: window has no id", "window": window,
        }

    try:
        has_wmctrl = bool(shutil.which("wmctrl"))
    except Exception:  # noqa: BLE001 - fall through to xdotool
        has_wmctrl = False
    if has_wmctrl:
        argv = ["wmctrl", "-i", "-a", str(window_id)]
    else:
        argv = ["xdotool", "windowactivate", str(window_id)]

    try:
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=5,
        )
    except Exception as exc:  # noqa: BLE001 - act reports, never raises
        return {
            "ok": False, "action": action,
            "error": f"focus failed: {type(exc).__name__}: {exc}",
            "window": window,
        }
    returncode = getattr(result, "returncode", 0)
    if isinstance(returncode, int) and returncode != 0:
        detail = _as_text(getattr(result, "stderr", "")).strip()
        return {
            "ok": False, "action": action,
            "error": f"focus failed (rc={returncode})"
                     + (f": {detail}" if detail else ""),
            "window": window,
        }
    return {"ok": True, "action": action, "error": None, "window": window}


def act(action, title_contains, geofence=None):
    """Act on a window by title substring. Never raises.

    Returns {"ok": bool, "action": str, "error": str|None, "window": ...}.
    The only supported action is ``"focus_window"`` (unknown actions ->
    "unknown action", without listing windows). The first window from
    :func:`window_list` whose title contains ``title_contains``
    case-insensitively is focused, preferring ``wmctrl -i -a <id>``
    when wmctrl is present, else ``xdotool windowactivate <id>``.
    No match -> "window not found"; a geofence deny is decided before
    any focus subprocess runs.
    """
    try:
        return _act_inner(action, title_contains, geofence)
    except Exception as exc:  # noqa: BLE001 - act reports, never raises
        return {
            "ok": False, "action": action,
            "error": f"act failed: {type(exc).__name__}: {exc}",
            "window": None,
        }


APP_ADAPTERS = {
    "terminal": {"open_cmd": ["gnome-terminal"], "kind": "shell"},
    "editor": {"open_cmd": ["gedit"], "kind": "gui"},
    "file-manager": {"open_cmd": ["xdg-open"], "kind": "gui"},
}


def _probe_adapters_inner():
    result = {}
    for name, adapter in APP_ADAPTERS.items():
        if not isinstance(adapter, dict):
            result[name] = {"kind": None, "available": False, "open_cmd": []}
            continue
        open_cmd = list(adapter.get("open_cmd") or [])
        available = False
        if open_cmd:
            try:
                available = bool(shutil.which(open_cmd[0]))
            except Exception:  # noqa: BLE001 - a broken probe is "absent"
                available = False
        if not available and name == "file-manager":
            try:
                available = bool(shutil.which("xdg-open"))
            except Exception:  # noqa: BLE001
                available = False
        result[name] = {
            "kind": adapter.get("kind"),
            "available": available,
            "open_cmd": open_cmd,
        }
    return result


def probe_adapters():
    """Probe the known app adapters. Never raises.

    Returns {name: {"kind": str, "available": bool, "open_cmd": [...]}}.
    ``available`` is ``bool(shutil.which(open_cmd[0]))`` -- with an
    ``xdg-open`` fallback lookup for "file-manager" -- and each
    ``open_cmd`` is a copy, so callers cannot mutate ``APP_ADAPTERS``.
    """
    try:
        return _probe_adapters_inner()
    except Exception:  # noqa: BLE001 - report unavailable, never raise
        result = {}
        try:
            items = list(APP_ADAPTERS.items())
        except Exception:  # noqa: BLE001
            items = []
        for name, adapter in items:
            if isinstance(adapter, dict):
                result[name] = {
                    "kind": adapter.get("kind"),
                    "available": False,
                    "open_cmd": list(adapter.get("open_cmd") or []),
                }
            else:
                result[name] = {
                    "kind": None, "available": False, "open_cmd": []}
        return result


def _acc_name(acc):
    """Accessible name via ``getName()`` (or a ``name`` attribute)."""
    getter = getattr(acc, "getName", None)
    if callable(getter):
        value = getter()
        return "" if value is None else str(value)
    value = getattr(acc, "name", "")
    if callable(value):
        value = value()
    return "" if value is None else str(value)


def _acc_role(acc):
    """Accessible role string via ``getRoleName()``/``getRole()``/attrs."""
    for method_name in ("getRoleName", "getRole"):
        getter = getattr(acc, method_name, None)
        if not callable(getter):
            continue
        value = getter()
        if value is None:
            return ""
        if isinstance(value, str):
            return value
        name_attr = getattr(value, "name", None)
        if isinstance(name_attr, str) and name_attr:
            return name_attr
        return str(value)
    for attr in ("roleName", "role"):
        value = getattr(acc, attr, None)
        if callable(value):
            value = value()
        if value is None:
            continue
        if isinstance(value, str):
            return value
        name_attr = getattr(value, "name", None)
        if isinstance(name_attr, str) and name_attr:
            return name_attr
        return str(value)
    return ""


def _acc_children(acc):
    """Children of ``acc``. Never raises; a failing subtree yields ``[]``.

    Iteration (``for child in acc``) is preferred when the object
    supports it; otherwise fall back to the index protocol
    (``childCount`` / ``getChildCount()`` plus ``getChildAt(i)``), and
    finally to a literal ``children`` list attribute if one is present.
    """
    children = None
    if getattr(type(acc), "__iter__", None) is not None:
        try:
            children = list(acc)
        except Exception:  # noqa: BLE001 - fall back to the index protocol
            children = None
    if children is not None:
        return [child for child in children if child is not None]

    count = None
    for attr in ("childCount", "child_count", "getChildCount"):
        try:
            value = getattr(acc, attr, None)
            if callable(value):
                value = value()
            if value is not None:
                count = int(value)
                break
        except Exception:  # noqa: BLE001 - try the next spelling
            continue
    if count is not None:
        getter = getattr(acc, "getChildAt", None)
        if not callable(getter):
            getter = getattr(acc, "childAt", None)
        collected = []
        for index in range(max(0, count)):
            try:
                if callable(getter):
                    child = getter(index)
                else:
                    child = acc[index]
            except Exception:  # noqa: BLE001 - skip just this child
                continue
            if child is not None:
                collected.append(child)
        return collected

    try:
        kids = getattr(acc, "children", None)
        if isinstance(kids, (list, tuple)):
            return [child for child in kids if child is not None]
    except Exception:  # noqa: BLE001 - no usable children
        pass
    return []


def _walk_elements(name_contains, max_results):
    """Walk the AT-SPI tree; return ``(matches, error)``. Never raises.

    ``matches`` is a list of ``({"name", "role", "window"}, acc)`` pairs
    in depth-first order. ``error`` is ``None`` on success,
    ``"pyatspi not available"`` when the module is absent, or a
    ``getDesktop`` failure string otherwise. At most 5000 nodes are
    visited and nesting deeper than 12 is not descended into; every
    per-node pyatspi call is wrapped so one failing subtree is skipped
    rather than aborting the walk. The reported ``window`` is the name
    of the nearest ``frame``/``window``/dialog ancestor (or the node
    itself when it is one), or ``""`` when there is none.
    """
    try:
        module = _pyatspi()
    except Exception:  # noqa: BLE001 - a broken probe is "absent"
        module = None
    if module is None:
        return [], "pyatspi not available"
    try:
        desktop_obj = module.Registry.getDesktop(0)
    except Exception as exc:  # noqa: BLE001 - report, never raise
        return [], f"getDesktop failed: {type(exc).__name__}: {exc}"
    if desktop_obj is None:
        return [], "getDesktop failed: no desktop"

    try:
        limit = 20 if max_results is None else int(max_results)
    except Exception:  # noqa: BLE001 - a bad cap falls back to the default
        limit = 20
    if limit <= 0:
        return [], None

    needle = "" if name_contains is None else str(name_contains).lower()
    matches = []
    visited = 0
    # Stack entries: (accessible, depth, window-ancestor name). Children
    # are pushed reversed so popping visits them in natural DFS order.
    stack = [(desktop_obj, 0, "")]
    while stack:
        if visited >= 5000 or len(matches) >= limit:
            break
        acc, depth, window_ancestor = stack.pop()
        if depth > 12:
            continue
        visited += 1
        try:
            name = _acc_name(acc)
            role = _acc_role(acc)
        except Exception:  # noqa: BLE001 - skip the failing subtree
            continue
        role_lower = role.lower()
        is_window = any(token in role_lower for token in _WINDOW_ROLE_TOKENS)
        window = (name or window_ancestor) if is_window else window_ancestor
        if needle in name.lower():
            matches.append(
                ({"name": name, "role": role, "window": window}, acc))
            if len(matches) >= limit:
                break
        if depth >= 12:
            continue
        try:
            children = _acc_children(acc)
        except Exception:  # noqa: BLE001 - skip the failing subtree
            continue
        for child in reversed(children):
            stack.append((child, depth + 1, window))
    return matches, None


def find_elements(name_contains, max_results=20):
    """Find AT-SPI elements by name substring. Never raises.

    Returns {"elements": [{"name": str, "role": str, "window": str}],
    "source": "pyatspi"|"unavailable", "error": str|None}. When
    pyatspi is absent the result is exactly {"elements": [],
    "source": "unavailable", "error": "pyatspi not available"}.
    Otherwise the desktop is walked from ``Registry.getDesktop(0)``
    and every accessible whose name contains ``name_contains``
    case-insensitively is collected, up to ``max_results``.
    """
    try:
        matches, error = _walk_elements(name_contains, max_results)
    except Exception as exc:  # noqa: BLE001 - find_elements never raises
        return {
            "elements": [],
            "source": "unavailable",
            "error": f"find_elements failed: {type(exc).__name__}: {exc}",
        }
    if error == "pyatspi not available":
        return {
            "elements": [], "source": "unavailable",
            "error": "pyatspi not available",
        }
    if error is not None:
        return {"elements": [], "source": "pyatspi", "error": error}
    return {
        "elements": [dict(info) for info, _acc in matches],
        "source": "pyatspi",
        "error": None,
    }


def _acc_action_count(acc):
    """Action count of ``acc`` as int, or ``None`` when unknown."""
    try:
        getter = getattr(acc, "getActionCount", None)
        if callable(getter):
            return int(getter())
    except Exception:  # noqa: BLE001 - unknown; caller falls back to doAction
        return None
    for attr in ("actionCount", "action_count", "nActions"):
        try:
            value = getattr(acc, attr, None)
            if callable(value):
                value = value()
            if value is not None:
                return int(value)
        except Exception:  # noqa: BLE001 - try the next spelling
            continue
    return None


def _act_element_inner(action, name_contains, geofence):
    if action not in ("focus", "activate", "click"):
        return {
            "ok": False, "action": action,
            "error": "unknown action", "element": None,
        }

    matches, error = _walk_elements(name_contains, 1)
    if error is not None:
        # "pyatspi not available" or a getDesktop failure string.
        return {
            "ok": False, "action": action, "error": error, "element": None,
        }
    if not matches:
        return {
            "ok": False, "action": action,
            "error": "element not found", "element": None,
        }

    info, obj = matches[0]
    element = dict(info)

    # No actuation call of any kind may happen past a geofence deny:
    # the fence is checked against the element's window first.
    if geofence and not geofence_allows(element.get("window", ""), geofence):
        return {
            "ok": False, "action": action,
            "error": f"geofence deny: {element.get('window', '')}",
            "element": element,
        }

    if action == "focus":
        grab = getattr(obj, "grabFocus", None)
        if not callable(grab):
            return {
                "ok": False, "action": action,
                "error": "element has no grabFocus", "element": element,
            }
        try:
            result = grab()
        except Exception as exc:  # noqa: BLE001 - act reports, never raises
            return {
                "ok": False, "action": action,
                "error": f"focus failed: {type(exc).__name__}: {exc}",
                "element": element,
            }
        if result is False:
            return {
                "ok": False, "action": action,
                "error": "focus failed", "element": element,
            }
        return {"ok": True, "action": action, "error": None,
                "element": element}

    # "activate" and its alias "click".
    count = _acc_action_count(obj)
    if count is not None and count <= 0:
        return {
            "ok": False, "action": action,
            "error": "element has no actions", "element": element,
        }
    do_action = getattr(obj, "doAction", None)
    if not callable(do_action):
        return {
            "ok": False, "action": action,
            "error": "element has no actions", "element": element,
        }
    try:
        result = do_action(0)
    except Exception as exc:  # noqa: BLE001 - act reports, never raises
        return {
            "ok": False, "action": action,
            "error": f"{action} failed: {type(exc).__name__}: {exc}",
            "element": element,
        }
    if result is False:
        return {
            "ok": False, "action": action,
            "error": f"{action} failed", "element": element,
        }
    return {"ok": True, "action": action, "error": None,
            "element": element}


def act_element(action, name_contains, geofence=None):
    """Act on the first AT-SPI element matching a name substring.

    Returns {"ok": bool, "action": str, "error": str|None,
    "element": {"name", "role", "window"}|None}. Never raises.

    Actions: ``"focus"`` -> ``obj.grabFocus()``; ``"activate"`` /
    ``"click"`` (alias) -> ``obj.doAction(0)`` when the element reports
    actions (``getActionCount() > 0``), else "element has no actions".
    Unknown action -> "unknown action". pyatspi absent -> "pyatspi not
    available"; no match -> "element not found"; a geofence deny
    against the element's window -> "geofence deny: <window>" with no
    actuation call made. All pyatspi calls are wrapped: failures
    report ``ok`` False with the exception text as the error.
    """
    try:
        return _act_element_inner(action, name_contains, geofence)
    except Exception as exc:  # noqa: BLE001 - act_element never raises
        return {
            "ok": False, "action": action,
            "error": f"act_element failed: {type(exc).__name__}: {exc}",
            "element": None,
        }
