"""Creative-backend probes and deterministic video-job *plans*.

Probes only -- no fake backends.  Nothing in this module executes a render:
``probe_backends`` asks the machine what is installed (``shutil.which`` plus
a ``--version`` first-line parse, 5s timeout, never raising) and
``plan_video_job`` returns a deterministic plan dict whose steps are gated
on those probes.  When a backend is missing the step carries
``{"available": False, "reason": "<backend> not installed"}`` and the reason
is mirrored into ``blocked_reasons``; a plan never fabricates a render.

``probe_3d_sources`` is an honest, designed extension point for
Sketchfab-style sourcing: it reports that the capability is not implemented
instead of pretending to fetch anything.
"""
import importlib.util
import shutil
import subprocess
import sys

__all__ = [
    "probe_backends",
    "plan_video_job",
    "probe_3d_sources",
]

_VERSION_TIMEOUT_S = 5

_KIND_ALIASES = {
    "blender_render": "blender_render",
    "render": "blender_render",
    "blender": "blender_render",
    "ffmpeg_concat": "ffmpeg_concat",
    "concat": "ffmpeg_concat",
    "ffmpeg": "ffmpeg_concat",
    "manim_animation": "manim_animation",
    "motion_graphics": "manim_animation",
    "manim": "manim_animation",
}


def _first_line(text):
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped[:512]
    return None


def _run_version(argv):
    """First line of ``argv`` output (stdout, else stderr), or None."""
    try:
        proc = subprocess.run(
            list(argv),
            capture_output=True,
            text=True,
            timeout=_VERSION_TIMEOUT_S,
        )
    except Exception:  # noqa: BLE001 - probes must never raise
        return None
    return _first_line(proc.stdout) or _first_line(proc.stderr)


def _which(name):
    try:
        return shutil.which(name)
    except Exception:  # noqa: BLE001 - probes must never raise
        return None


def _probe_binary(name):
    path = _which(name)
    if not path:
        return {"present": False, "version": None}
    return {"present": True, "version": _run_version([path, "--version"])}


def _probe_manim():
    """Present via the ``manim`` binary or the importable ``manim`` module.

    ``importlib.util.find_spec`` locates the module without importing it;
    the version probe then runs ``sys.executable -c 'import manim; ...'``
    (the module analogue of ``python3 -c 'import manim'``).
    """
    path = _which("manim")
    if path:
        return {"present": True, "version": _run_version([path, "--version"])}
    try:
        spec = importlib.util.find_spec("manim")
    except Exception:  # noqa: BLE001 - probes must never raise
        spec = None
    if spec is None:
        return {"present": False, "version": None}
    version = _run_version([
        sys.executable, "-c",
        "import manim; print(getattr(manim, '__version__', '') or 'present')",
    ])
    return {"present": True, "version": version}


def probe_backends():
    """Probe creative backends on this machine.  Never raises.

    Returns ``{blender, ffmpeg, manim, gh}`` where each value is
    ``{"present": bool, "version": str | None}`` -- ``version`` is the
    first line of ``<backend> --version`` (stdout, else stderr) when the
    backend is present, else ``None``.
    """
    probes = {}
    for name in ("blender", "ffmpeg", "gh"):
        try:
            probes[name] = _probe_binary(name)
        except Exception:  # noqa: BLE001 - probes must never raise
            probes[name] = {"present": False, "version": None}
    try:
        probes["manim"] = _probe_manim()
    except Exception:  # noqa: BLE001 - probes must never raise
        probes["manim"] = {"present": False, "version": None}
    # Stable, documented key order: blender, ffmpeg, manim, gh.
    return {
        "blender": probes["blender"],
        "ffmpeg": probes["ffmpeg"],
        "manim": probes["manim"],
        "gh": probes["gh"],
    }


def _step(name, backend, available, reason, argv):
    return {
        "name": name,
        "backend": backend,
        "available": bool(available),
        "reason": reason,
        "argv": [str(part) for part in argv],
    }


def plan_video_job(kind, assets, out_path):
    """Return a deterministic, probe-gated plan for a video job.

    Kinds (aliases in parentheses):

    - ``"blender_render"`` (``"render"``, ``"blender"``) -- needs blender;
      argv template renders the first asset (a ``.blend`` file).
    - ``"ffmpeg_concat"`` (``"concat"``, ``"ffmpeg"``) -- needs ffmpeg;
      argv template concatenates ``assets`` via the concat demuxer syntax.
    - ``"manim_animation"`` (``"motion_graphics"``, ``"manim"``) -- needs
      the ``manim`` binary or module; argv template renders the first asset
      (a scene ``.py`` file) with ``out_path`` as ``--media_dir``.

    The returned dict is ``{kind, out_path, assets, steps, blocked_reasons,
    available, executed}`` where each step is ``{name, backend, available,
    reason, argv}``.  ``executed`` is always ``False``: planning never runs
    anything.  If the backend is missing (or assets/out_path are absent) the
    step is unavailable with an exact reason such as
    ``"blender not installed"`` and that reason appears in
    ``blocked_reasons``.  Unknown kinds raise ``ValueError``.
    """
    requested = str(kind or "").strip().lower().replace("-", "_")
    canonical = _KIND_ALIASES.get(requested)
    if canonical is None:
        raise ValueError(
            "unknown video job kind %r; expected one of "
            "'blender_render', 'ffmpeg_concat', 'manim_animation'" % (kind,))

    if assets is None:
        asset_list = []
    elif isinstance(assets, str):
        asset_list = [assets]
    else:
        asset_list = [str(asset) for asset in assets]
    out = str(out_path or "")

    probes = probe_backends()
    steps = []
    blocked_reasons = []

    if canonical == "blender_render":
        present = bool(probes["blender"]["present"])
        exe = _which("blender") or "blender"
        blend = asset_list[0] if asset_list else "<blend-file>"
        argv = [exe, "--background", blend,
                "--render-output", out or "<out_path>",
                "--render-anim"]
        if not present:
            reason = "blender not installed"
        elif not asset_list:
            reason = "blender_render requires at least one asset (.blend file)"
        elif not out:
            reason = "blender_render requires out_path"
        else:
            reason = None
        steps.append(_step("blender_render", "blender", reason is None,
                           reason, argv))

    elif canonical == "ffmpeg_concat":
        present = bool(probes["ffmpeg"]["present"])
        exe = _which("ffmpeg") or "ffmpeg"
        concat_arg = ("concat:" + "|".join(asset_list)) if asset_list \
            else "concat:<asset1>|<asset2>"
        argv = [exe, "-y", "-i", concat_arg, "-c", "copy",
                out or "<out_path>"]
        if not present:
            reason = "ffmpeg not installed"
        elif not asset_list:
            reason = "ffmpeg_concat requires at least one asset"
        elif not out:
            reason = "ffmpeg_concat requires out_path"
        else:
            reason = None
        steps.append(_step("ffmpeg_concat", "ffmpeg", reason is None,
                           reason, argv))

    else:  # manim_animation
        present = bool(probes["manim"]["present"])
        manim_bin = _which("manim")
        if manim_bin:
            prefix = [manim_bin]
        elif present:
            # Module-only install: `python -m manim`.
            prefix = [sys.executable, "-m", "manim"]
        else:
            prefix = ["manim"]
        scene = asset_list[0] if asset_list else "<scene.py>"
        argv = prefix + ["-qm", scene, "--media_dir", out or "<out_path>"]
        if not present:
            reason = "manim not installed"
        elif not asset_list:
            reason = "manim_animation requires at least one asset (scene .py file)"
        elif not out:
            reason = "manim_animation requires out_path"
        else:
            reason = None
        steps.append(_step("manim_animation", "manim", reason is None,
                           reason, argv))

    for step in steps:
        if not step["available"] and step["reason"]:
            blocked_reasons.append(step["reason"])

    return {
        "kind": canonical,
        "out_path": out,
        "assets": asset_list,
        "steps": steps,
        "blocked_reasons": blocked_reasons,
        "available": bool(steps) and all(s["available"] for s in steps),
        "executed": False,
    }


def probe_3d_sources():
    """Honest capability notes for Sketchfab-style 3D sourcing.

    Not implemented: fetching assets would need ``SKETCHFAB_API_KEY`` in the
    vault plus an egress grant.  This is the designed extension point -- it
    never fabricates a fetch.
    """
    return {
        "api_requires_key": True,
        "implemented": False,
        "reason": "needs SKETCHFAB_API_KEY in vault + egress grant",
    }
