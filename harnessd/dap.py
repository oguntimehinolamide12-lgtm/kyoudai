"""Debug Adapter Protocol probe: honest debugpy availability.

Reports whether ``debugpy`` is actually importable / on ``PATH`` --
never fakes capability. ``launch_config`` is a pure builder for a DAP
launch configuration dict; it does not start any debug session.
Stdlib only. ``importlib.util.find_spec`` is wrapped by the module-level
:func:`_find_debugpy` (patchable in tests) and ``shutil.which`` is called
through its module. Nothing raises except :func:`launch_config`, which
raises :class:`ValueError` for an empty/non-string program.
"""
import importlib.util
import shutil

__all__ = ["probe", "launch_config", "session_status"]


def _find_debugpy():
    """Return the ``debugpy`` module spec, or None. Never raises."""
    try:
        return importlib.util.find_spec("debugpy")
    except Exception:  # noqa: BLE001 - any lookup failure is "absent"
        return None


def probe():
    """Probe debugpy availability. Never raises.

    Returns {"debugpy": bool, "supported": bool, "error": str|None}.
    ``debugpy`` is present iff ``_find_debugpy()`` returns a spec or
    ``shutil.which("debugpy")`` finds an executable.
    """
    present = False
    try:
        present = bool(_find_debugpy())
    except Exception:  # noqa: BLE001 - a broken lookup is "absent"
        present = False
    if not present:
        try:
            present = bool(shutil.which("debugpy"))
        except Exception:  # noqa: BLE001 - a broken PATH probe is "absent"
            present = False
    return {
        "debugpy": present,
        "supported": present,
        "error": None if present else "debugpy not installed",
    }


def launch_config(program, cwd=None):
    """Build a DAP launch configuration for *program*. Pure builder.

    Raises :class:`ValueError` if *program* is not a non-empty string.
    """
    if not isinstance(program, str) or not program.strip():
        raise ValueError("program must be a non-empty string")
    return {
        "version": "0.2.0",
        "configurations": [
            {
                "name": "Kyoudai attach",
                "type": "python",
                "request": "launch",
                "program": program,
                "cwd": cwd,
                "justMyCode": False,
                "console": "independent",
            }
        ],
    }


def session_status():
    """Report debug-session status. Never raises.

    No live sessions are tracked, so ``active`` is honestly always
    False; ``supported`` reflects whether debugpy is available at all.
    """
    try:
        supported = probe()["supported"]
    except Exception:  # noqa: BLE001 - report unsupported, never raise
        supported = False
    return {"active": False, "supported": supported}
