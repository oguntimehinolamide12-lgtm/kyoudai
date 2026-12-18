"""ADB phone loop (scoped): probe attached devices and push/pull files.

Every function reports, never raises. Local paths for push/pull are
confined to a caller-supplied workspace root, and remote paths
containing a ``..`` segment are refused without invoking adb.
``subprocess.run``/``shutil.which`` are called through their modules so
tests can patch ``harnessd.phone.subprocess.run`` /
``harnessd.phone.shutil.which`` hermetically.
"""
import shutil
import subprocess
from pathlib import Path


def adb_path():
    """Path to the ``adb`` executable, or None. Never raises."""
    try:
        return shutil.which("adb")
    except Exception:  # noqa: BLE001 - a broken PATH probe is "absent"
        return None


def _within(root, path):
    """True if ``path`` resolved is ``root`` resolved or inside it."""
    try:
        root_resolved = Path(root).resolve()
        path_resolved = Path(path).resolve()
    except Exception:  # noqa: BLE001 - confinement check reports, never raises
        return False
    try:
        return (
            path_resolved == root_resolved
            or path_resolved.is_relative_to(root_resolved)
        )
    except AttributeError:  # very old Python fallback
        try:
            path_resolved.relative_to(root_resolved)
            return True
        except Exception:  # noqa: BLE001
            return False


def _has_dotdot(remote_path):
    """True if a remote path contains a literal ``..`` segment."""
    parts = str(remote_path).replace("\\", "/").split("/")
    return ".." in parts


def _output(result):
    """(stdout, stderr) as text from a completed process / test double."""
    out = getattr(result, "stdout", "") or ""
    err = getattr(result, "stderr", "") or ""
    if isinstance(out, bytes):
        out = out.decode("utf-8", errors="replace")
    if isinstance(err, bytes):
        err = err.decode("utf-8", errors="replace")
    return str(out), str(err)


def probe():
    """List attached adb devices: {"adb", "devices", "error"}. Never raises.

    ``adb`` is a bool (whether the executable was found); devices keep
    their reported state, including unauthorized/offline.
    """
    try:
        adb = adb_path()
    except Exception as e:  # noqa: BLE001
        return {"adb": False, "devices": [], "error": str(e) or type(e).__name__}
    if not adb:
        return {"adb": False, "devices": [], "error": "adb not found"}
    try:
        result = subprocess.run(
            ["adb", "devices"], capture_output=True, text=True, timeout=5
        )
    except Exception as e:  # noqa: BLE001
        return {"adb": True, "devices": [], "error": str(e) or type(e).__name__}
    try:
        returncode = getattr(result, "returncode", 0)
        stdout, stderr = _output(result)
        if returncode != 0:
            error = (
                stderr.strip()
                or stdout.strip()
                or f"adb devices failed ({returncode})"
            )
            return {"adb": True, "devices": [], "error": error}
        devices = []
        for line in stdout.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("List of devices"):
                continue
            if stripped.startswith("*"):  # daemon chatter, if any
                continue
            if "\t" in line:
                serial, state = line.split("\t", 1)
                serial = serial.strip()
                state = state.strip()
            else:
                parts = stripped.split()
                if not parts:
                    continue
                serial = parts[0]
                state = parts[1] if len(parts) > 1 else ""
            if not serial:
                continue
            state_parts = state.split()
            state = state_parts[0] if state_parts else ""
            # unauthorized/offline devices are included, with their state.
            devices.append({"serial": serial, "state": state})
        return {"adb": True, "devices": devices, "error": None}
    except Exception as e:  # noqa: BLE001
        return {"adb": True, "devices": [], "error": str(e) or type(e).__name__}


def push(local, remote, root=None):
    """adb push a local file from within ``root`` to ``remote``.

    Refuses (without invoking adb) when the local path is outside
    ``root`` or the remote path contains a ``..`` segment. Never raises.
    """
    try:
        if _has_dotdot(remote) or not _within(root, local):
            return {"ok": False, "error": "outside workspace root"}
    except Exception:  # noqa: BLE001
        return {"ok": False, "error": "outside workspace root"}
    try:
        result = subprocess.run(
            ["adb", "push", str(local), str(remote)],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e) or type(e).__name__}
    try:
        returncode = getattr(result, "returncode", 0)
        if returncode == 0:
            return {"ok": True, "error": None}
        stdout, stderr = _output(result)
        error = (
            stderr.strip()
            or stdout.strip()
            or f"adb push failed ({returncode})"
        )
        return {"ok": False, "error": error}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e) or type(e).__name__}


def pull(remote, local, root=None):
    """adb pull ``remote`` to a local destination within ``root``.

    Symmetric to :func:`push`. Never raises.
    """
    try:
        if _has_dotdot(remote) or not _within(root, local):
            return {"ok": False, "error": "outside workspace root"}
    except Exception:  # noqa: BLE001
        return {"ok": False, "error": "outside workspace root"}
    try:
        result = subprocess.run(
            ["adb", "pull", str(remote), str(local)],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e) or type(e).__name__}
    try:
        returncode = getattr(result, "returncode", 0)
        if returncode == 0:
            return {"ok": True, "error": None}
        stdout, stderr = _output(result)
        error = (
            stderr.strip()
            or stdout.strip()
            or f"adb pull failed ({returncode})"
        )
        return {"ok": False, "error": error}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e) or type(e).__name__}
