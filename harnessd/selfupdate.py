"""Governed self-update: tiered, ledgered, CAS-pointer-only promotion.

Tiers (a draft's tier is floored by its target; a caller may only raise it):

* **A -- draft-only.**  Skill drafts.  This module only registers them;
  ``apply`` always refuses tier A with ``TIER_A_DRAFT_ONLY``.  Humans flip
  A drafts through the separate marketplace pipeline.
* **B -- human-approved apply.**  Requires explicit ``approve is True``,
  an approver, and a passing shadow eval (structural checks + judge).
  A skipped/absent judge is **not** a pass for B/C.
* **C -- safety plane, human-authored-flip only.**  Targets on the safety
  plane (see ``SAFETY_PLANE_FILES`` / segments below) additionally require
  the full battery, measured at apply time: ``doctor_fn`` pass,
  ``ledger_verify_fn`` True, ``corpus_fn`` pass (a missing callback
  refuses), and ``author != approver``.

``apply`` is **pointer-only** (``"pointer_only": True`` in the result): it
snapshots the current target file's bytes into CAS, verifies the snapshot,
then moves the ledger-linked active pointer in
``state/selfupdate/active.json``.  It does **not** overwrite live source
files; the integrator performs actual file changes through the human
DiffGate.  Running tasks keep their frozen snapshot (out of scope here).

Every step is ledgered through the injected
``ledger_sink(kind, summary, payload)`` callback.  All persisted records
are written atomically (tempfile + ``os.replace``); corruption surfaces as
honest error envelopes, never exceptions, on expected failure paths.
"""

from __future__ import annotations

import copy
import hashlib
import inspect
import json
import os
import re
import tempfile
import time
import uuid
from pathlib import Path

try:  # canonical envelopes are the single source in protocol.py
    from .protocol import err as _err
    from .protocol import ok as _ok
except Exception:  # pragma: no cover - standalone-module fallback
    try:
        from harnessd.protocol import err as _err
        from harnessd.protocol import ok as _ok
    except Exception:  # pragma: no cover
        def _ok(summary, artifacts=None, next_actions=None):
            return {"status": "ok", "summary": str(summary),
                    "next_actions": list(next_actions or []),
                    "artifacts": list(artifacts or []), "error": None}

        def _err(code, message, safe_retry=False):
            return {"status": "error", "summary": str(message),
                    "next_actions": [], "artifacts": [],
                    "error": {"code": code, "message": str(message),
                              "safe_retry": bool(safe_retry),
                              "stop_condition": None}}

__all__ = [
    "SAFETY_PLANE_FILES",
    "SAFETY_PLANE_SEGMENTS",
    "MAX_ARTIFACT_BYTES",
    "classify_target",
    "SelfUpdater",
]

# Safety-plane basenames (tier C floor).  The normative set is
# kernel/ledger/judge/sandbox/trust plus the harness gateways that guard
# them; the list is deliberately conservative.
SAFETY_PLANE_FILES = {
    "kernel.py",
    "ledger.py",
    "judge.py",
    "sandbox.py",
    "trust.py",
    "tools.py",
    "prompt.py",
    "gateway.py",
    "vault.py",
    "api.py",
    "mcp_gateway.py",
    "connections.py",
    "triggers.py",
    "cua_driver.py",
    "selfupdate.py",
    "marketplace.py",
    "browser_pilot.py",
    "forge.py",
    "intent.py",
}

# Path segments (matched per segment, plus substring for basenames such as
# "judge_rules.py") that floor a target to tier C.
SAFETY_PLANE_SEGMENTS = {"judge", "sandbox", "trust", "safety"}

MAX_ARTIFACT_BYTES = 1024 * 1024

_TIER_RANK = {"A": 0, "B": 1, "C": 2}

_SECRET_PATTERNS = (
    re.compile(
        r"(?i)\b(?:password|passwd|pwd|api[_-]?key|apikey|secret|"
        r"access[_-]?token|auth[_-]?token)\b\s*[:=]\s*\S+"
    ),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"),
)

_PASS_WORDS = {
    "pass", "passed", "ok", "accept", "accepted", "approve", "approved",
    "success", "succeeded", "true",
}
_FAIL_WORDS = {
    "fail", "failed", "reject", "rejected", "deny", "denied", "error",
    "false",
}


# ---------------------------------------------------------------------------
# Tier classification
# ---------------------------------------------------------------------------


def classify_target(path, kind=None) -> str:
    """Return the tier floor for *path*: "C" safety plane, "A" skill, else "B".

    Safety wins over skill: any safety-plane basename, any
    ``judge``/``sandbox``/``trust``/``safety`` path segment, or a basename
    containing one of those words floors the target to "C".  Skill drafts
    (``kind`` of skill/skills/skill_draft, a ``skill``/``skills`` segment,
    or a ``SKILL.md`` basename) floor to "A".  Everything else floors to
    "B".  This is a floor: callers may raise a tier, never lower it.
    """
    text = str(path or "").strip()
    segments = [seg for seg in re.split(r"[\\/]+", text) if seg]
    lowered = [seg.lower() for seg in segments]
    basename = lowered[-1] if lowered else ""

    if basename in SAFETY_PLANE_FILES:
        return "C"
    if any(seg in SAFETY_PLANE_SEGMENTS for seg in lowered):
        return "C"
    if any(word in basename for word in ("judge", "sandbox", "trust", "safety", "kernel")):
        return "C"

    kind_text = str(kind or "").strip().lower()
    if kind_text in {"skill", "skills", "skill_draft", "skill-draft"}:
        return "A"
    if basename == "skill.md":
        return "A"
    if "skill" in lowered or "skills" in lowered:
        return "A"

    return "B"


def _higher_tier(a, b) -> str:
    return a if _TIER_RANK[a] >= _TIER_RANK[b] else b


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _now_ms() -> int:
    return int(time.time() * 1000)


def _slug(text, fallback="target") -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", str(text or "").lower()).strip("-")
    return slug[:48] or fallback


def _atomic_write_json(path, obj) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=str(path.parent), prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(obj, handle, indent=1, sort_keys=True)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _read_json(path):
    """Return (obj, None) or (None, error_code).  Never raises."""
    path = Path(path)
    if not path.is_file():
        return None, "NOT_FOUND"
    try:
        obj = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError, UnicodeDecodeError):
        return None, "CORRUPT"
    if not isinstance(obj, dict):
        return None, "CORRUPT"
    return obj, None


def _as_bytes(content):
    if isinstance(content, bytes):
        return content
    if isinstance(content, (bytearray, memoryview)):
        return bytes(content)
    if isinstance(content, str):
        return content.encode("utf-8")
    return None


def _interpret_verdict(value):
    """Map a judge/doctor/corpus callback result to pass/fail/skipped."""
    if value is True:
        return "pass"
    if value is False:
        return "fail"
    if value is None:
        return "skipped"
    if isinstance(value, str):
        word = value.strip().lower()
        if word in _PASS_WORDS:
            return "pass"
        if word in _FAIL_WORDS:
            return "fail"
        if word == "":
            return "skipped"
        return "fail"
    if isinstance(value, dict):
        for key in ("verdict", "status", "result", "decision", "outcome"):
            if key in value:
                return _interpret_verdict(value[key])
        for key in ("pass", "ok", "accepted", "approved"):
            if key in value:
                return "pass" if value[key] else "fail"
        if value.get("error"):
            return "fail"
        return "skipped"
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return "pass" if value else "fail"
    return "fail"


def _invoke(fn, summary):
    """Call an injected callback with the summary iff it accepts an argument.

    Judge callbacks receive the draft summary; zero-argument batteries
    (doctor/corpus/ledger-verify measured as ``fn()``) are called bare.
    Signature introspection decides; a TypeError from the introspected
    call shape falls back to the other shape.
    """
    wants_arg = True
    try:
        signature = inspect.signature(fn)
        params = list(signature.parameters.values())
        positional = [
            p for p in params
            if p.kind in (p.POSITIONAL_ONLY, p.POSITIONAL_OR_KEYWORD)
        ]
        has_var = any(p.kind == p.VAR_POSITIONAL for p in params)
        wants_arg = has_var or len(positional) >= 1
    except (TypeError, ValueError):
        wants_arg = True
    # Call exactly once in the introspected shape: a TypeError raised
    # INSIDE the callback must propagate (retrying bare would double-
    # invoke side effects and could mask the failure as a pass).
    if wants_arg:
        return fn(summary)
    return fn()


class _LocalCas:
    """Minimal CAS fallback (used only when no Cas is injected)."""

    def __init__(self, directory):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def put(self, data: bytes) -> str:
        digest = hashlib.sha256(data).hexdigest()
        dest = self.dir / digest
        if not dest.exists():
            fd, tmp = tempfile.mkstemp(dir=str(self.dir), prefix=".tmp-")
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                os.replace(tmp, dest)
            except BaseException:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        return digest

    def get(self, digest: str):
        path = self.dir / str(digest)
        return path.read_bytes() if path.is_file() else None


def _default_cas(state_dir):
    try:
        from .cas import Cas
    except Exception:
        try:
            from harnessd.cas import Cas
        except Exception:
            return _LocalCas(Path(state_dir) / "cas")
    return Cas(Path(state_dir) / "cas")


# ---------------------------------------------------------------------------
# SelfUpdater
# ---------------------------------------------------------------------------


class SelfUpdater:
    """Tiered self-update registrar/applier over an injected CAS.

    ``state_dir`` layout: ``<state_dir>/selfupdate/drafts/<id>.json`` and
    ``<state_dir>/selfupdate/active.json`` (atomic writes).  ``cas`` is a
    content-addressed store with ``put(bytes) -> hash`` / ``get(hash)``
    (see ``harnessd.cas.Cas``); when omitted a CAS under ``state_dir/cas``
    is used.  All other collaborators are injected callbacks.
    """

    def __init__(
        self,
        state_dir,
        cas=None,
        ledger_sink=None,
        judge_fn=None,
        doctor_fn=None,
        ledger_verify_fn=None,
        corpus_fn=None,
    ):
        self.state_dir = Path(state_dir)
        self.base = self.state_dir / "selfupdate"
        self.drafts_dir = self.base / "drafts"
        self.active_path = self.base / "active.json"
        self.drafts_dir.mkdir(parents=True, exist_ok=True)

        if cas is None:
            cas = _default_cas(self.state_dir)
        if not callable(getattr(cas, "put", None)) or not callable(
            getattr(cas, "get", None)
        ):
            raise TypeError("cas must provide put(bytes) and get(hash)")
        self.cas = cas

        self.ledger_sink = ledger_sink
        self.judge_fn = judge_fn
        self.doctor_fn = doctor_fn
        self.ledger_verify_fn = ledger_verify_fn
        self.corpus_fn = corpus_fn

    # -- plumbing --------------------------------------------------------

    def _ledger(self, kind, summary, payload):
        sink = self.ledger_sink
        if not callable(sink):
            return
        try:
            sink(kind, str(summary), copy.deepcopy(payload))
        except Exception as _e:  # noqa: BLE001 - never break the store, but be loud
            import sys as _sys
            print(f"[kyoudai] WARNING: selfupdate ledger sink failed: {_e!r}",
                  file=_sys.stderr)

    def _draft_path(self, draft_id) -> Path:
        name = Path(str(draft_id or "")).name
        if name.lower().endswith(".json"):
            name = name[:-5]
        return self.drafts_dir / ("%s.json" % name)

    def _load_draft(self, draft_id):
        """Return (record, error_code, message)."""
        safe = Path(str(draft_id or "")).name
        if safe.lower().endswith(".json"):
            safe = safe[:-5]
        if not safe:
            return None, "NOT_FOUND", "draft id is required"
        record, code = _read_json(self._draft_path(safe))
        if code == "NOT_FOUND":
            return None, code, "draft %r not found" % safe
        if code is not None or record is None:
            return None, "CORRUPT_RECORD", "draft %r is corrupt" % safe
        return record, None, ""

    def _load_active(self):
        """Return (active_obj_or_None, error_code_or_None)."""
        if not self.active_path.is_file():
            return None, None
        return _read_json(self.active_path)

    def _resolve_target_file(self, target):
        """First existing file for a (possibly relative) target, or None."""
        raw = str(target or "")
        if not raw:
            return None
        path = Path(raw)
        if path.is_absolute():
            candidates = [path]
        else:
            candidates = [
                self.state_dir / path,
                self.state_dir.parent / path,
                Path.cwd() / path,
                path,
            ]
        seen = set()
        for candidate in candidates:
            key = str(candidate)
            if key in seen:
                continue
            seen.add(key)
            try:
                if candidate.is_file():
                    return candidate
            except OSError:
                continue
        return None

    @staticmethod
    def _augment(result, **fields):
        for key, value in fields.items():
            result[key] = value
        return result

    def _refuse(self, code, message, draft=None, **extra):
        result = _err(code, message)
        fields = {"pointer_only": False}
        fields.update(extra)
        if draft is not None:
            fields["draft_id"] = draft.get("id")
            fields["id"] = draft.get("id")
            if "tier" not in fields:
                fields["tier"] = draft.get("tier")
        return self._augment(result, **fields)

    # -- propose ----------------------------------------------------------

    def propose(self, kind, target_path, content_bytes_or_text, author, tier=None):
        """Register a draft artefact in CAS.  Never applies anything.

        Envelope (``protocol.ok``/``err`` shape) augmented with the draft
        fields ``id``/``draft_id``, ``tier`` (floored by classification;
        a requested tier may only raise the floor), ``cas_hash``,
        ``target``, ``kind``, ``author`` and the full ``draft`` record.
        """
        if not isinstance(author, str) or not author.strip():
            return self._refuse("AUTHOR_REQUIRED", "author is required")
        if not str(target_path or "").strip():
            return self._refuse("TARGET_REQUIRED", "target_path is required")
        target_text = str(target_path)

        data = _as_bytes(content_bytes_or_text)
        if data is None:
            return self._refuse(
                "INVALID_CONTENT", "content must be bytes or text"
            )
        if len(data) > MAX_ARTIFACT_BYTES:
            return self._refuse(
                "ARTIFACT_TOO_LARGE",
                "artefact is %d bytes; cap is %d"
                % (len(data), MAX_ARTIFACT_BYTES),
            )

        kind_text = str(kind or "").strip().lower()
        floor = classify_target(target_text, kind_text or None)
        effective_tier = floor
        if tier is not None:
            requested = str(tier).strip().upper()
            if requested not in _TIER_RANK:
                return self._refuse(
                    "INVALID_TIER", "tier must be 'A', 'B' or 'C'"
                )
            effective_tier = _higher_tier(floor, requested)

        try:
            cas_hash = self.cas.put(data)
        except Exception as exc:
            return self._refuse("CAS_ERROR", "CAS put failed: %s" % exc)

        created_ms = _now_ms()
        stem = Path(target_text).stem or "target"
        draft_id = "%d-%s-%s-%s" % (
            created_ms,
            _slug(stem),
            str(cas_hash)[:8],
            uuid.uuid4().hex[:6],
        )
        record = {
            "id": draft_id,
            "kind": kind_text or "code",
            "target": target_text,
            "tier": effective_tier,
            "cas_hash": cas_hash,
            "author": author,
            "status": "draft",
            "created_ms": created_ms,
        }
        try:
            _atomic_write_json(self._draft_path(draft_id), record)
        except OSError as exc:
            return self._refuse(
                "STORAGE_ERROR", "writing draft record failed: %s" % exc
            )

        self._ledger(
            "selfupdate.proposed",
            "draft %s registered for tier %s target %s"
            % (draft_id, effective_tier, target_text),
            copy.deepcopy(record),
        )
        result = _ok(
            "draft %s registered (tier %s); not applied" % (draft_id, effective_tier),
            artifacts=[copy.deepcopy(record)],
        )
        return self._augment(
            result,
            id=draft_id,
            draft_id=draft_id,
            kind=record["kind"],
            target=target_text,
            tier=effective_tier,
            cas_hash=cas_hash,
            author=author,
            draft=copy.deepcopy(record),
        )

    # -- shadow eval -------------------------------------------------------

    def shadow_eval(self, draft_id):
        """Structural checks + judge over the draft summary.

        Returns an envelope augmented with the eval shape
        ``{id, draft_id, verdict, judge_verdict, structural_only, checks,
        size_bytes, cas_hash}`` where verdict is "pass"/"fail"/"skipped".
        An absent judge yields verdict "skipped" (honestly labelled
        ``structural_only``) -- never a pass.  The eval is persisted onto
        the draft record for ``apply`` to consume.
        """
        record, code, message = self._load_draft(draft_id)
        if record is None:
            result = _err(code or "NOT_FOUND", message or "draft not found")
            safe = Path(str(draft_id or "")).name
            return self._augment(
                result, id=safe, draft_id=safe, verdict="fail",
                structural_only=True,
            )

        cas_hash = record.get("cas_hash")
        data = None
        cas_error = ""
        try:
            data = self.cas.get(cas_hash) if cas_hash else None
        except Exception as exc:
            cas_error = str(exc)
        if data is None:
            data = b""
            cas_present = False
        else:
            cas_present = True
        if isinstance(data, str):
            data = data.encode("utf-8")
        elif not isinstance(data, (bytes, bytearray)):
            data = b""
            cas_present = False
        data = bytes(data)

        text = data.decode("utf-8", errors="replace")
        checks = {
            "cas_present": bool(cas_present),
            "cas_integrity": bool(cas_present and cas_hash
                                  and hashlib.sha256(data).hexdigest() == cas_hash),
            "non_empty": len(data) > 0,
            "size_ok": len(data) <= MAX_ARTIFACT_BYTES,
            "no_secrets": not any(p.search(text) for p in _SECRET_PATTERNS),
        }
        checks["structural_pass"] = all(checks.values())

        summary = {
            "id": record.get("id"),
            "kind": record.get("kind"),
            "target": record.get("target"),
            "tier": record.get("tier"),
            "cas_hash": cas_hash,
            "author": record.get("author"),
            "size_bytes": len(data),
            "checks": dict(checks),
            "content_preview": text[:500],
        }

        judge_error = ""
        if self.judge_fn is None:
            judge_verdict = "skipped"
        else:
            try:
                judge_verdict = _interpret_verdict(
                    _invoke(self.judge_fn, summary)
                )
            except Exception as exc:  # a crashing judge is a fail, honestly
                judge_verdict = "fail"
                judge_error = str(exc)[:200]

        if not checks["structural_pass"]:
            verdict = "fail"
        elif judge_verdict == "pass":
            verdict = "pass"
        elif judge_verdict == "skipped":
            verdict = "skipped"
        else:
            verdict = "fail"

        evaluated_ms = _now_ms()
        eval_core = {
            "id": record.get("id"),
            "draft_id": record.get("id"),
            "verdict": verdict,
            "judge_verdict": judge_verdict,
            "structural_only": judge_verdict == "skipped",
            "checks": dict(checks),
            "size_bytes": len(data),
            "cas_hash": cas_hash,
            "evaluated_ms": evaluated_ms,
        }
        if judge_error:
            eval_core["judge_error"] = judge_error
        if cas_error:
            eval_core["cas_error"] = cas_error[:200]

        record["eval"] = copy.deepcopy(eval_core)
        record["eval_verdict"] = verdict
        if record.get("status") not in {"applied"}:
            record["status"] = "draft"
        try:
            _atomic_write_json(self._draft_path(record.get("id")), record)
        except OSError as exc:
            result = _err("STORAGE_ERROR", "persisting eval failed: %s" % exc)
            return self._augment(
                result, id=record.get("id"), draft_id=record.get("id"),
                verdict="fail", structural_only=True, eval=eval_core,
            )

        self._ledger(
            "selfupdate.shadow_eval",
            "shadow eval for draft %s verdict=%s (tier %s)"
            % (record.get("id"), verdict, record.get("tier")),
            {
                "draft_id": record.get("id"),
                "target": record.get("target"),
                "tier": record.get("tier"),
                "eval": copy.deepcopy(eval_core),
            },
        )
        result = _ok(
            "shadow eval verdict=%s for draft %s" % (verdict, record.get("id")),
            artifacts=[copy.deepcopy(eval_core)],
        )
        return self._augment(
            result,
            id=record.get("id"),
            draft_id=record.get("id"),
            tier=record.get("tier"),
            target=record.get("target"),
            verdict=verdict,
            judge_verdict=judge_verdict,
            structural_only=eval_core["structural_only"],
            checks=dict(checks),
            size_bytes=len(data),
            cas_hash=cas_hash,
            eval=copy.deepcopy(eval_core),
        )

    # -- apply -------------------------------------------------------------

    def _battery_refusal(self, record, approver):
        """Tier-C full battery.  Return (code, message) or (None, "")."""
        summary = {
            "id": record.get("id"),
            "kind": record.get("kind"),
            "target": record.get("target"),
            "tier": record.get("tier"),
            "cas_hash": record.get("cas_hash"),
            "author": record.get("author"),
            "approver": approver,
            "eval": copy.deepcopy(record.get("eval") or {}),
        }
        battery = (
            ("doctor_fn", self.doctor_fn, "DOCTOR", "doctor"),
            ("ledger_verify_fn", self.ledger_verify_fn, "LEDGER_VERIFY", "ledger verify"),
            ("corpus_fn", self.corpus_fn, "CORPUS", "corpus"),
        )
        for _attr, fn, prefix, label in battery:
            if fn is None:
                return (
                    "%s_MISSING" % prefix,
                    "tier C requires a %s callback; none configured" % label,
                )
            try:
                verdict = _interpret_verdict(_invoke(fn, summary))
            except Exception as exc:
                verdict = "fail"
                detail = ": %s" % str(exc)[:200]
            else:
                detail = ""
            if verdict != "pass":
                return (
                    "%s_FAILED" % prefix,
                    "%s callback did not pass (verdict=%s)%s"
                    % (label, verdict, detail),
                )
        return None, ""

    def apply(self, draft_id, approve=False, approver=None):
        """Apply a draft by moving the active CAS pointer (pointer_only).

        Tier A always refuses (``TIER_A_DRAFT_ONLY``).  Tier B requires
        ``approve is True``, an approver, and a passing shadow eval.
        Tier C additionally requires the full measured battery and
        ``author != approver``.  On success the pre-apply target bytes are
        snapshotted into CAS and verified before the pointer moves; live
        source files are never overwritten here.
        """
        record, code, message = self._load_draft(draft_id)
        if record is None:
            return self._refuse(code or "NOT_FOUND", message or "draft not found")

        tier = str(record.get("tier") or "").upper()
        if tier not in _TIER_RANK:
            self._ledger(
                "selfupdate.apply_refused",
                "apply refused for draft %s: corrupt tier" % record.get("id"),
                {"draft_id": record.get("id"), "code": "CORRUPT_RECORD"},
            )
            return self._refuse(
                "CORRUPT_RECORD", "draft record has an invalid tier", record
            )
        # Re-classify at apply time: the persisted tier is editable
        # state and must never lower the floor for this target/kind.
        _fresh_tier = classify_target(record.get("target") or "", record.get("kind"))
        if _TIER_RANK.get(_fresh_tier, 0) > _TIER_RANK[tier]:
            tier = _fresh_tier

        def refuse(refuse_code, refuse_message):
            self._ledger(
                "selfupdate.apply_refused",
                "apply refused for draft %s: %s" % (record.get("id"), refuse_code),
                {
                    "draft_id": record.get("id"),
                    "tier": tier,
                    "target": record.get("target"),
                    "cas_hash": record.get("cas_hash"),
                    "code": refuse_code,
                },
            )
            return self._refuse(refuse_code, refuse_message, record, tier=tier)

        if tier == "A":
            return refuse(
                "TIER_A_DRAFT_ONLY",
                "tier A drafts are never applied here; "
                "humans flip them via the marketplace pipeline",
            )
        if approve is not True:
            return refuse(
                "APPROVAL_REQUIRED", "apply requires approve is True"
            )
        if not isinstance(approver, str) or not approver.strip():
            return refuse(
                "APPROVER_REQUIRED", "apply requires a named approver"
            )

        author = record.get("author")
        if tier == "C" and not str(author or "").strip():
            return refuse(
                "AUTHOR_REQUIRED",
                "tier C requires a named author (author != approver)",
            )
        if tier == "C" and str(author or "").strip().casefold() == \
                str(approver or "").strip().casefold():
            return refuse(
                "AUTHOR_EQUALS_APPROVER",
                "tier C requires author != approver",
            )

        eval_core = record.get("eval")
        if not isinstance(eval_core, dict):
            return refuse(
                "EVAL_REQUIRED", "run shadow_eval before apply"
            )
        verdict = eval_core.get("verdict") or record.get("eval_verdict")
        if verdict == "skipped":
            return refuse(
                "JUDGE_SKIPPED",
                "shadow eval verdict is 'skipped' (no judge pass); "
                "a skipped judge is not a pass",
            )
        if verdict != "pass":
            return refuse(
                "EVAL_NOT_PASSED",
                "shadow eval verdict is %r, not 'pass'" % (verdict,),
            )
        # Bind eval to the exact artefact: a hand-forged eval verdict in
        # the editable draft record (or one from different bytes) must
        # not apply. Mirrors marketplace.promote's content binding.
        if eval_core.get("cas_hash") != record.get("cas_hash"):
            return refuse(
                "EVAL_NOT_BOUND",
                "eval verdict is not bound to this draft's cas_hash; "
                "re-run shadow_eval",
            )

        if tier == "C":
            battery_code, battery_message = self._battery_refusal(record, approver)
            if battery_code is not None:
                return refuse(battery_code, battery_message)

        cas_hash = record.get("cas_hash")
        if not cas_hash:
            return refuse("CORRUPT_RECORD", "draft record has no cas_hash")
        try:
            artefact = self.cas.get(cas_hash)
        except Exception as exc:
            return refuse("CAS_ERROR", "reading artefact from CAS failed: %s" % exc)
        if artefact is None:
            return refuse("CAS_MISSING", "artefact %s missing from CAS" % cas_hash)
        _art_bytes = artefact.encode("utf-8") if isinstance(artefact, str) else artefact
        if hashlib.sha256(_art_bytes).hexdigest() != cas_hash:
            return refuse(
                "CAS_HASH_MISMATCH",
                "CAS artefact bytes do not hash to record cas_hash; "
                "refusing to apply corrupted content",
            )

        # Idempotent re-apply: pointer already at this artefact — report
        # success without appending a duplicate history entry.
        _cur_active, _cur_code = self._load_active()
        if _cur_code is None and isinstance(_cur_active, dict) and \
                _cur_active.get("artifact_hash") == cas_hash and \
                _cur_active.get("target") == record.get("target") and \
                _cur_active.get("draft_id") == record.get("id"):
            return {"ok": True, "status": "already_applied",
                    "artifact_hash": cas_hash, "cas_hash": cas_hash,
                    "pointer_only": True,
                    "summary": "draft %s already active; no history appended"
                               % record.get("id")}

        # Pre-apply snapshot of the current live target (verified via CAS
        # read-back before any pointer change).
        snapshot_hash = None
        target_file = self._resolve_target_file(record.get("target"))
        if target_file is not None:
            try:
                live_bytes = Path(target_file).read_bytes()
                snapshot_hash = self.cas.put(live_bytes)
                readback = self.cas.get(snapshot_hash)
            except Exception as exc:
                return refuse(
                    "SNAPSHOT_FAILED", "pre-apply snapshot failed: %s" % exc
                )
            _rb = readback.encode("utf-8") if isinstance(readback, str) else readback
            if _rb != live_bytes:
                return refuse(
                    "BACKUP_VERIFY_FAILED",
                    "pre-apply snapshot could not be verified in CAS",
                )

        active_obj, active_code = self._load_active()
        if active_code is not None:
            return refuse(
                "CORRUPT_STATE", "active pointer record is corrupt (%s)" % active_code
            )
        prior_active = None
        history = []
        if isinstance(active_obj, dict) and active_obj.get("artifact_hash"):
            prior_active = active_obj
            stored_history = active_obj.get("history")
            if isinstance(stored_history, list):
                history = copy.deepcopy(stored_history)

        # prev_hash is the previous *pointer* when one exists (so rollback
        # is exactly one step back), else the pre-apply snapshot hash.
        if prior_active is not None:
            prev_hash = prior_active.get("artifact_hash")
        else:
            prev_hash = snapshot_hash

        applied_ms = _now_ms()
        entry = {
            "artifact_hash": cas_hash,
            "draft_id": record.get("id"),
            "tier": tier,
            "applied_ms": applied_ms,
            "prev_hash": prev_hash,
            "snapshot_hash": snapshot_hash,
            "target": record.get("target"),
            "author": author,
            "approver": approver,
        }
        new_active = {
            "artifact_hash": cas_hash,
            "draft_id": record.get("id"),
            "tier": tier,
            "applied_ms": applied_ms,
            "prev_hash": prev_hash,
            "snapshot_hash": snapshot_hash,
            "target": record.get("target"),
            "history": history + [copy.deepcopy(entry)],
        }
        try:
            _atomic_write_json(self.active_path, new_active)
        except OSError as exc:
            return refuse(
                "STORAGE_ERROR", "writing active pointer failed: %s" % exc
            )

        record["status"] = "applied"
        record["applied_ms"] = applied_ms
        record["approver"] = approver
        record["prev_hash"] = prev_hash
        record["snapshot_hash"] = snapshot_hash
        draft_saved = True
        try:
            _atomic_write_json(self._draft_path(record.get("id")), record)
        except OSError:
            draft_saved = False

        self._ledger(
            "selfupdate.applied",
            "draft %s applied (tier %s, pointer_only)" % (record.get("id"), tier),
            {
                "draft_id": record.get("id"),
                "tier": tier,
                "target": record.get("target"),
                "artifact_hash": cas_hash,
                "cas_hash": cas_hash,
                "prev_hash": prev_hash,
                "snapshot_hash": snapshot_hash,
                "author": author,
                "approver": approver,
                "pointer_only": True,
            },
        )
        result = _ok(
            "draft %s applied (tier %s); pointer_only -- integrator "
            "performs file changes via the diff gate" % (record.get("id"), tier),
            artifacts=[copy.deepcopy(new_active)],
        )
        return self._augment(
            result,
            id=record.get("id"),
            draft_id=record.get("id"),
            tier=tier,
            target=record.get("target"),
            cas_hash=cas_hash,
            artifact_hash=cas_hash,
            prev_hash=prev_hash,
            snapshot_hash=snapshot_hash,
            approver=approver,
            pointer_only=True,
            draft_saved=draft_saved,
            active=copy.deepcopy(new_active),
        )

    # -- rollback -----------------------------------------------------------

    def rollback(self, approver=None):
        """Revert the active pointer one step (to ``prev_hash``).

        Enveloped result with ``pointer_only: True`` on success;
        ``NO_PREVIOUS`` when there is no earlier artefact/snapshot.
        """
        if not isinstance(approver, str) or not approver.strip():
            result = _err("APPROVER_REQUIRED", "rollback requires a named approver")
            return self._augment(result, pointer_only=False)

        active_obj, active_code = self._load_active()
        if active_code is not None:
            result = _err("CORRUPT_POINTER",
                          "active pointer is corrupt (%s); refusing to roll back" % active_code)
            return self._augment(result, pointer_only=False)
        if not isinstance(active_obj, dict) or not active_obj.get("artifact_hash"):
            result = _err("NO_PREVIOUS", "no active pointer to roll back")
            return self._augment(result, pointer_only=False)

        history = active_obj.get("history")
        history = copy.deepcopy(history) if isinstance(history, list) else []
        current_hash = active_obj.get("artifact_hash")
        target_hash = active_obj.get("prev_hash")
        if target_hash is None:
            if len(history) >= 2:
                target_hash = history[-2].get("artifact_hash")
            else:
                result = _err("NO_PREVIOUS", "no previous artefact to roll back to")
                return self._augment(result, pointer_only=False)

        new_history = history
        if history and isinstance(history[-1], dict) \
                and history[-1].get("artifact_hash") == current_hash:
            new_history = history[:-1]

        restored_entry = None
        for entry in reversed(new_history):
            if isinstance(entry, dict) and entry.get("artifact_hash") == target_hash:
                restored_entry = entry
                break

        now_ms = _now_ms()
        if restored_entry is not None:
            new_active = {
                "artifact_hash": target_hash,
                "draft_id": restored_entry.get("draft_id"),
                "tier": restored_entry.get("tier") or active_obj.get("tier"),
                "applied_ms": restored_entry.get("applied_ms") or now_ms,
                "prev_hash": restored_entry.get("prev_hash"),
                "snapshot_hash": restored_entry.get("snapshot_hash"),
                "target": restored_entry.get("target") or active_obj.get("target"),
                "history": new_history,
            }
        else:
            new_active = {
                "artifact_hash": target_hash,
                "draft_id": None,
                "tier": active_obj.get("tier"),
                "applied_ms": now_ms,
                "prev_hash": None,
                "snapshot_hash": target_hash,
                "target": active_obj.get("target"),
                "history": new_history,
            }
        try:
            _atomic_write_json(self.active_path, new_active)
        except OSError as exc:
            result = _err("STORAGE_ERROR", "writing active pointer failed: %s" % exc)
            return self._augment(result, pointer_only=False)

        self._ledger(
            "selfupdate.rollback",
            "rolled back %s -> %s" % (current_hash, target_hash),
            {
                "from_hash": current_hash,
                "to_hash": target_hash,
                "draft_id": new_active.get("draft_id"),
                "approver": approver,
                "pointer_only": True,
            },
        )
        result = _ok(
            "rolled back pointer to %s (pointer_only)" % target_hash,
            artifacts=[copy.deepcopy(new_active)],
        )
        return self._augment(
            result,
            pointer_only=True,
            artifact_hash=target_hash,
            prev_artifact_hash=current_hash,
            draft_id=new_active.get("draft_id"),
            restored_draft_id=new_active.get("draft_id"),
            approver=approver,
            active=copy.deepcopy(new_active),
        )

    # -- reads ---------------------------------------------------------------

    def active(self):
        """Current active pointer dict, or None when nothing is applied.
        Corrupt pointer files surface as {"corrupt": True, ...} — never
        silently indistinguishable from "nothing applied"."""
        active_obj, _code = self._load_active()
        if _code is not None:
            return {"corrupt": True, "error": _code}
        if not isinstance(active_obj, dict) or not active_obj.get("artifact_hash"):
            return None
        return copy.deepcopy(active_obj)

    def history(self):
        """Applied history entries (oldest first); [] when nothing applied."""
        current = self.active()
        if current is None:
            return []
        stored = current.get("history")
        return copy.deepcopy(stored) if isinstance(stored, list) else []

    def get_draft(self, draft_id):
        """Draft record dict or None."""
        record, _code, _msg = self._load_draft(draft_id)
        return copy.deepcopy(record) if record is not None else None

    def list_drafts(self):
        """All draft records, sorted by (created_ms, id)."""
        out = []
        if self.drafts_dir.is_dir():
            for path in sorted(self.drafts_dir.glob("*.json")):
                record, _code = _read_json(path)
                if record is not None:
                    out.append(record)
        out.sort(key=lambda r: (r.get("created_ms") or 0, str(r.get("id") or "")))
        return copy.deepcopy(out)
