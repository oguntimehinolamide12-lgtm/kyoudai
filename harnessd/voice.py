"""Voice transcription probe: report the STT backend actually present.

Honest probe only -- never fakes capability. If no supported backend
is found on ``PATH`` (``whisper`` CLI or ``whisper-cli``), :func:`probe`
says so and :func:`transcribe` short-circuits without running anything.
Stdlib only. ``shutil.which`` and ``subprocess.run`` are called through
their modules so tests can patch them hermetically. Nothing raises.
"""
import shutil
import subprocess
import tempfile
from pathlib import Path

__all__ = ["probe", "transcribe"]

_NO_BACKEND_ERROR = "no STT backend found (trial-gated per plan)"
_TIMEOUT_SECONDS = 120


def _as_text(value):
    """Coerce a subprocess stdout/stderr value to str (bytes-safe)."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    return value if isinstance(value, str) else str(value)


def _stderr_tail(value, limit=500):
    """Return the tail of stderr text, stripped (for error messages)."""
    text = _as_text(value).strip()
    if len(text) > limit:
        text = text[-limit:]
    return text


def _which(name):
    """``bool(shutil.which(name))`` that never raises."""
    try:
        return bool(shutil.which(name))
    except Exception:  # noqa: BLE001 - a broken PATH probe is "absent"
        return False


def probe():
    """Probe for a speech-to-text backend. Never raises.

    Returns {"whisper_cli": bool, "whisper_cpp": bool,
    "supported": bool, "backend": "whisper"|"whisper-cpp"|None,
    "error": str|None}. ``whisper_cli`` is ``shutil.which("whisper")``
    present; ``whisper_cpp`` is ``shutil.which("whisper-cli")`` present.
    The ``whisper`` CLI backend is preferred when both are present.
    """
    try:
        whisper_cli = _which("whisper")
        whisper_cpp = _which("whisper-cli")
    except Exception:  # noqa: BLE001 - probe reports, never raises
        whisper_cli = False
        whisper_cpp = False
    supported = bool(whisper_cli or whisper_cpp)
    if whisper_cli:
        backend = "whisper"
    elif whisper_cpp:
        backend = "whisper-cpp"
    else:
        backend = None
    return {
        "whisper_cli": whisper_cli,
        "whisper_cpp": whisper_cpp,
        "supported": supported,
        "backend": backend,
        "error": None if supported else _NO_BACKEND_ERROR,
    }


def _is_within_root(audio_path, root):
    """True iff the resolved audio path lies within the resolved root."""
    try:
        resolved = Path(audio_path).resolve()
        resolved_root = Path(root).resolve()
        resolved.relative_to(resolved_root)
        return True
    except Exception:  # noqa: BLE001 - unresolvable counts as outside
        return False


def _run(cmd):
    """Run *cmd* via ``subprocess.run`` (120s timeout, captured output)."""
    return subprocess.run(
        cmd, capture_output=True, text=True, timeout=_TIMEOUT_SECONDS,
    )


def _failure_result(backend, result):
    """Build the failure dict for a non-zero backend exit."""
    returncode = getattr(result, "returncode", None)
    tail = _stderr_tail(getattr(result, "stderr", ""))
    if not tail:
        # No stderr detail: fall back to stdout so the error still says
        # something useful about what the backend produced.
        tail = _stderr_tail(getattr(result, "stdout", ""))
    error = f"{backend} failed (exit {returncode})"
    if tail:
        error += f": {tail}"
    return {"ok": False, "text": None, "error": error}


def _transcribe_inner(audio_path, root=None):
    info = probe()
    if not info["supported"]:
        return {"ok": False, "text": None, "error": info["error"]}

    if audio_path is None or str(audio_path) == "":
        return {"ok": False, "text": None, "error": "audio_path is required"}
    path_str = str(audio_path)

    if root is not None and not _is_within_root(path_str, root):
        return {"ok": False, "text": None, "error": "outside workspace root"}

    backend = info["backend"]

    if backend == "whisper":
        with tempfile.TemporaryDirectory() as tmpdir:
            cmd = [
                "whisper", path_str,
                "--output_format", "txt",
                "--output_dir", tmpdir,
            ]
            result = _run(cmd)
            if getattr(result, "returncode", None) != 0:
                return _failure_result(backend, result)
            out_path = Path(tmpdir) / (Path(path_str).stem + ".txt")
            if not out_path.exists():
                # Fall back to any txt the backend dropped in the fresh
                # temp dir (still deterministic: sorted, first match).
                candidates = sorted(Path(tmpdir).glob("*.txt"))
                if not candidates:
                    return {
                        "ok": False, "text": None,
                        "error": (
                            "whisper failed: no transcript file produced "
                            f"in {tmpdir}"
                        ),
                    }
                out_path = candidates[0]
            text = out_path.read_text(encoding="utf-8", errors="replace")
            return {"ok": True, "text": text.strip(), "error": None}

    # whisper-cpp: model discovery is out of scope for this probe; just
    # run whisper-cli on the file and capture stdout as the transcript.
    cmd = ["whisper-cli", "-f", path_str]
    result = _run(cmd)
    if getattr(result, "returncode", None) != 0:
        return _failure_result(backend, result)
    text = _as_text(getattr(result, "stdout", "")).strip()
    return {"ok": True, "text": text, "error": None}


def transcribe(audio_path, root=None):
    """Transcribe *audio_path* with the probed backend. Never raises.

    Returns {"ok": bool, "text": str|None, "error": str|None}:
    no backend -> probe error, no subprocess; outside ``root`` ->
    refused, no subprocess; ``whisper`` reads the produced txt file;
    ``whisper-cli`` uses captured stdout; 120s timeout; non-zero exit
    reports the stderr tail.
    """
    try:
        return _transcribe_inner(audio_path, root=root)
    except subprocess.TimeoutExpired as exc:  # noqa: BLE001 - report, don't raise
        detail = _stderr_tail(getattr(exc, "stderr", None) or getattr(exc, "output", None))
        error = f"transcription timed out after {_TIMEOUT_SECONDS}s"
        if detail:
            error += f": {detail}"
        return {"ok": False, "text": None, "error": error}
    except Exception as exc:  # noqa: BLE001 - transcribe reports, never raises
        return {
            "ok": False,
            "text": None,
            "error": f"transcribe failed: {type(exc).__name__}: {exc}",
        }
