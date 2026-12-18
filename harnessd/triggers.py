"""Webhook triggers + connector-pack registry for Kyoudai v2.

Pure stdlib logic: no sockets are opened here. Webhook *ingress* is
``TriggerRegistry.handle_webhook`` — the kernel/api layer calls it with
an already-read body and headers, and creates the task from the
returned goal string. The HMAC secret itself is never stored by this
module: a trigger carries only ``secret_ref`` (the vault entry NAME)
and the actual bytes are obtained per-request through the injected
``secret_resolver(ref) -> bytes | None``.

Connector packs are *manifests pinned by content hash*. Registration
validates the manifest schema strictly; ``verify_pack`` recomputes the
sha256 of the actual content and, on drift, latches the pack to
``"suspended"`` (mirroring the MCP gateway's drift latch). Declared
permissions are stored verbatim for a future enforcement layer to
compare against actual behaviour — this module does not enforce them.

Persistence is atomic (tempfile in the target dir + ``os.replace``).
Corrupt state files raise :class:`ValueError` — they are never silently
discarded and overwritten with an empty registry.
"""
import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import tempfile
import threading
import time
import uuid
from pathlib import Path

__all__ = [
    "KNOWN_PERMISSIONS",
    "DELIVERY_TTL_MS",
    "PAYLOAD_CAP_CHARS",
    "verify_hmac",
    "TriggerRegistry",
    "ConnectorRegistry",
]

#: Permissions a connector pack is allowed to declare. Anything else
#: in a manifest is rejected at registration time.
KNOWN_PERMISSIONS = {"tasks:create", "files:read", "net:egress", "secrets:read"}

#: How long a webhook delivery id is remembered for idempotency (24h).
DELIVERY_TTL_MS = 24 * 60 * 60 * 1000

#: Max decoded-body characters substituted into a goal template.
PAYLOAD_CAP_CHARS = 4000

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_PLACEHOLDER_RE = re.compile(r"\{(payload|event)\}")

# Header names (lowercased) tried, in order, for the HMAC signature.
_SIGNATURE_HEADERS = (
    "x-hub-signature-256",
    "x-hub-signature",
    "x-signature-256",
    "x-signature",
    "signature",
    "x-webhook-signature",
    "x-trigger-signature",
    "webhook-signature",
)

# Header names (lowercased) tried, in order, for the delivery id.
_DELIVERY_HEADERS = ("x-delivery-id", "x-github-delivery", "idempotency-key")

_EVENT_HEADER = "x-github-event"


def _now_ms():
    return int(time.time() * 1000)


def _coerce_bytes(value):
    """bytes/bytearray/memoryview/str -> bytes; None -> b""; else None."""
    if value is None:
        return b""
    if isinstance(value, bytes):
        return value
    if isinstance(value, (bytearray, memoryview)):
        return bytes(value)
    if isinstance(value, str):
        return value.encode("utf-8")
    return None


def verify_hmac(secret: bytes, body: bytes, signature_header: str) -> bool:
    """True iff ``signature_header`` is the HMAC-SHA256 of ``body``.

    Accepts a bare lowercase/uppercase hex digest and the
    ``sha256=<hex>`` prefixed form (prefix matched case-insensitively).
    Comparison uses :func:`hmac.compare_digest`. Never raises: any
    missing/malformed input is simply ``False``.
    """
    try:
        if secret is None or body is None:
            return False
        secret_b = _coerce_bytes(secret)
        body_b = _coerce_bytes(body)
        if secret_b is None or body_b is None:
            return False
        if isinstance(signature_header, (bytes, bytearray)):
            sig = bytes(signature_header).decode("utf-8", "replace")
        elif isinstance(signature_header, str):
            sig = signature_header
        else:
            return False
        sig = sig.strip()
        if not sig:
            return False
        lowered = sig.lower()
        if lowered.startswith("sha256=") or lowered.startswith("sha256:"):
            candidate = sig[len("sha256="):].strip()
        else:
            candidate = sig
        if not candidate:
            return False
        expected = hmac.new(secret_b, body_b, hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, candidate.lower())
    except Exception:  # noqa: BLE001 - verification must never raise
        return False


def _atomic_write_json(path, data):
    """Write ``data`` as JSON atomically: tempfile in the same dir (so
    ``os.replace`` stays on one filesystem), flush+fsync, then replace.
    The temp file is cleaned up on any failure."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                     prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, indent=1))
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _normalize_headers(headers):
    """{lowercased-name: string-value}. Non-dict input -> {}. List
    values take their first element; bytes values are decoded."""
    out = {}
    if not headers:
        return out
    try:
        items = headers.items()
    except AttributeError:
        return out
    for key, value in items:
        if isinstance(key, (bytes, bytearray)):
            key_s = bytes(key).decode("utf-8", "replace")
        else:
            key_s = str(key)
        if isinstance(value, (list, tuple)):
            value = value[0] if value else ""
        if isinstance(value, (bytes, bytearray)):
            value = bytes(value).decode("utf-8", "replace")
        out[key_s.strip().lower()] = "" if value is None else str(value)
    return out


def _seen_key(trigger_id, delivery_id):
    """Length-prefixed idempotency key: collision-proof for crafted ids
    containing separators (legacy forms checked separately)."""
    tid = str(trigger_id)
    return f"{len(tid)}:{tid}:{delivery_id}"


def _first_header(normalized, names):
    for name in names:
        value = normalized.get(name)
        if value is not None and value.strip() != "":
            return value.strip()
    return None


def _id_and_enabled_aliases(trigger_id, kwargs):
    """Accept ``id=`` as an alias for the trigger-id positional."""
    if trigger_id is None and "id" in kwargs:
        trigger_id = kwargs.pop("id")
    if trigger_id is None and "trigger_id" in kwargs:
        trigger_id = kwargs.pop("trigger_id")
    if kwargs:
        raise TypeError(f"unexpected keyword argument(s): {', '.join(sorted(kwargs))}")
    return trigger_id


class TriggerRegistry:
    """Webhook triggers persisted to ``<state_dir>/triggers.json``.

    File shape: ``{"triggers": [...], "seen_deliveries": {id: ts_ms}}``.
    A trigger is ``{id, name, kind: "webhook", path_token, secret_ref,
    goal_template, enabled, created_ms}`` — ``secret_ref`` is the NAME
    of the vault entry holding the HMAC secret, never the secret.

    ``secret_resolver(ref) -> bytes | None`` is injected by the caller
    (kernel wiring); without one (or when it returns ``None``) every
    webhook is refused honestly instead of being accepted unchecked.
    State is re-read from disk at the start of every public operation
    so a second instance over the same dir sees the same truth, and a
    corrupt file raises ``ValueError`` rather than being wiped.
    """

    def __init__(self, state_dir, secret_resolver=None, **kwargs):
        if secret_resolver is None:
            for alias in ("resolver", "secret_lookup", "secret_getter"):
                if alias in kwargs:
                    secret_resolver = kwargs.pop(alias)
                    break
        if kwargs:
            raise TypeError(
                "unexpected keyword argument(s): " + ", ".join(sorted(kwargs)))
        self.state_dir = Path(state_dir)
        self.path = self.state_dir / "triggers.json"
        self.secret_resolver = secret_resolver
        self._lock = threading.RLock()
        self._triggers = []
        self._seen = {}
        self.state_dir.mkdir(parents=True, exist_ok=True)
        with self._lock:
            self._load_locked()

    # -- persistence --------------------------------------------------

    def _load_locked(self):
        """(Re)load state from disk. Missing file -> empty state.
        Corrupt/wrongly-shaped file -> ValueError (never wiped)."""
        if not self.path.is_file():
            self._triggers = []
            self._seen = {}
            return
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise ValueError(f"corrupt triggers file {self.path}: {e}") from e
        if not isinstance(data, dict):
            raise ValueError(
                f"corrupt triggers file {self.path}: top level is not an object")
        triggers = data.get("triggers", [])
        seen = data.get("seen_deliveries", {})
        if not isinstance(triggers, list) or not all(
                isinstance(t, dict) for t in triggers):
            raise ValueError(
                f"corrupt triggers file {self.path}: 'triggers' is not a list of objects")
        if not isinstance(seen, dict):
            raise ValueError(
                f"corrupt triggers file {self.path}: 'seen_deliveries' is not an object")
        clean_seen = {}
        for key, value in seen.items():
            try:
                clean_seen[str(key)] = int(value)
            except (TypeError, ValueError):
                raise ValueError(
                    f"corrupt triggers file {self.path}: "
                    f"seen_deliveries[{key!r}] is not a timestamp") from None
        self._triggers = copy.deepcopy(triggers)
        self._seen = clean_seen

    def _save_locked(self):
        _atomic_write_json(self.path, {
            "triggers": self._triggers,
            "seen_deliveries": self._seen,
        })

    def _prune_seen_locked(self, now_ms):
        """Drop delivery ids older than the TTL. Returns True if any
        were pruned (caller persists). Age == TTL is kept."""
        cutoff = now_ms - DELIVERY_TTL_MS
        kept = {k: v for k, v in self._seen.items() if v >= cutoff}
        pruned = len(kept) != len(self._seen)
        self._seen = kept
        return pruned

    # -- registry operations ------------------------------------------

    def create(self, name, goal_template, secret_ref):
        """Create a webhook trigger; returns the stored trigger dict
        (a copy). ``path_token`` is a fresh ``secrets.token_urlsafe(18)``.
        Raises ``ValueError`` on missing/blank fields."""
        for field, value in (("name", name),
                             ("goal_template", goal_template),
                             ("secret_ref", secret_ref)):
            if not isinstance(value, str) or not value.strip():
                raise ValueError(f"trigger {field} must be a non-empty string")
        with self._lock:
            self._load_locked()
            trigger = {
                "id": uuid.uuid4().hex,
                "name": name.strip(),
                "kind": "webhook",
                "path_token": secrets.token_urlsafe(18),
                "secret_ref": secret_ref.strip(),
                "goal_template": goal_template,
                "enabled": True,
                "created_ms": _now_ms(),
            }
            self._triggers.append(trigger)
            self._save_locked()
            return copy.deepcopy(trigger)

    def list(self):
        """All triggers (deep copies), in creation order."""
        with self._lock:
            self._load_locked()
            return copy.deepcopy(self._triggers)

    def get_trigger(self, trigger_id=None, **kwargs):
        """One trigger by id (deep copy), or ``None`` if unknown."""
        trigger_id = _id_and_enabled_aliases(trigger_id, kwargs)
        with self._lock:
            self._load_locked()
            for trigger in self._triggers:
                if trigger.get("id") == trigger_id:
                    return copy.deepcopy(trigger)
            return None

    def set_enabled(self, trigger_id=None, enabled=None, **kwargs):
        """Enable/disable a trigger by id. Returns the updated trigger
        dict (a copy), or ``{"ok": False, "error": "NOT_FOUND"}``."""
        trigger_id = _id_and_enabled_aliases(trigger_id, kwargs)
        if enabled is None:
            raise ValueError("set_enabled requires an enabled value")
        with self._lock:
            self._load_locked()
            for trigger in self._triggers:
                if trigger.get("id") == trigger_id:
                    trigger["enabled"] = bool(enabled)
                    self._save_locked()
                    return copy.deepcopy(trigger)
            return {"ok": False, "error": "NOT_FOUND"}

    def delete(self, trigger_id=None, **kwargs):
        """Delete a trigger by id. Returns
        ``{"ok": True, "deleted": id, "id": id}``, or
        ``{"ok": False, "error": "NOT_FOUND"}``."""
        trigger_id = _id_and_enabled_aliases(trigger_id, kwargs)
        with self._lock:
            self._load_locked()
            for idx, trigger in enumerate(self._triggers):
                if trigger.get("id") == trigger_id:
                    del self._triggers[idx]
                    self._save_locked()
                    return {"ok": True, "deleted": trigger_id, "id": trigger_id}
            return {"ok": False, "error": "NOT_FOUND"}

    # -- webhook ingress ------------------------------------------------

    def handle_webhook(self, path_token, body: bytes, headers: dict, now_ms=None):
        """Verify and (idempotently) accept one webhook delivery.

        Returns a dict; the caller (kernel) creates the task from
        ``goal``/``task_goal`` on success:

        - unknown token: exactly ``{"ok": False, "error": "NOT_FOUND"}``
        - no resolver / unknown secret ref: ``ok=False``,
          ``error="SECRET_UNAVAILABLE"`` (delivery NOT recorded)
        - bad/missing signature: ``ok=False``, ``error="BAD_SIGNATURE"``
          (delivery NOT recorded — a later valid retry still fires)
        - disabled trigger: ``ok=False``, ``error="DISABLED"``
        - duplicate delivery id (within 24h TTL): ``ok=True``,
          ``duplicate=True``, ``goal``/``task_goal`` are ``None``
        - accepted: ``{"ok": True, "trigger_id", "goal", "task_goal",
          "duplicate": False}`` where the goal has ``{payload}``
          replaced by the decoded body (``errors="replace"``, capped
          at 4000 chars) and ``{event}`` by the ``X-GitHub-Event``
          header (empty string when absent). Substitution is
          single-pass over the template, so payload text containing
          ``{event}`` is left literal.
        """
        now = int(now_ms) if now_ms is not None else _now_ms()
        body_b = _coerce_bytes(body)
        if body_b is None:
            body_b = b""
        normalized = _normalize_headers(headers)
        with self._lock:
            self._load_locked()
            if self._prune_seen_locked(now):
                self._save_locked()

            trigger = None
            if isinstance(path_token, str) and path_token:
                for candidate in self._triggers:
                    token = candidate.get("path_token")
                    if isinstance(token, str) and hmac.compare_digest(
                            token.encode("utf-8"), path_token.encode("utf-8")):
                        trigger = candidate
                        break
            if trigger is None:
                return {"ok": False, "error": "NOT_FOUND"}

            trigger_id = trigger.get("id")

            def refuse(error):
                return {"ok": False, "error": error, "trigger_id": trigger_id,
                        "goal": None, "task_goal": None, "duplicate": False}

            # Secret: resolved per-request by NAME; never stored here.
            secret_b = None
            resolver = self.secret_resolver
            secret_ref = trigger.get("secret_ref")
            if resolver is not None and isinstance(secret_ref, str) and secret_ref:
                try:
                    resolved = resolver(secret_ref)
                except Exception:  # noqa: BLE001 - a broken resolver refuses, never crashes ingress
                    resolved = None
                secret_b = _coerce_bytes(resolved) if resolved is not None else None
            if not secret_b:
                return refuse("SECRET_UNAVAILABLE")

            signature = _first_header(normalized, _SIGNATURE_HEADERS)
            if not signature or not verify_hmac(secret_b, body_b, signature):
                return refuse("BAD_SIGNATURE")

            if not trigger.get("enabled", True):
                return refuse("DISABLED")

            delivery_id = _first_header(normalized, _DELIVERY_HEADERS)
            # Idempotency is scoped PER TRIGGER: the same delivery id on
            # two different triggers is not a duplicate. New keys are
            # length-prefixed (collision-proof); legacy prefixed and
            # bare keys are still honoured for pre-upgrade deliveries.
            seen_key = _seen_key(trigger_id, delivery_id) if delivery_id is not None else None
            _legacy_keys = [f"{trigger_id}:{delivery_id}", str(delivery_id)] \
                if delivery_id is not None else []
            if seen_key is not None and (seen_key in self._seen
                                         or any(k in self._seen for k in _legacy_keys)):
                return {"ok": True, "trigger_id": trigger_id, "goal": None,
                        "task_goal": None, "duplicate": True,
                        "delivery_id": delivery_id}

            payload_text = body_b.decode("utf-8", "replace")[:PAYLOAD_CAP_CHARS]
            event_text = normalized.get(_EVENT_HEADER, "") or ""
            template = trigger.get("goal_template")
            if not isinstance(template, str):
                template = "" if template is None else str(template)

            def _replace(match):
                return payload_text if match.group(1) == "payload" else event_text

            goal = _PLACEHOLDER_RE.sub(_replace, template)

            if seen_key is not None:
                self._seen[seen_key] = now
                self._save_locked()

            return {"ok": True, "trigger_id": trigger_id, "goal": goal,
                    "task_goal": goal, "duplicate": False,
                    "delivery_id": delivery_id}

    def forget_delivery(self, trigger_id, delivery_id):
        """Undo a recorded delivery (e.g. downstream task creation failed
        after handle_webhook recorded it, so a valid retry can fire).
        Tries current, legacy-prefixed, and bare key forms."""
        if delivery_id is None:
            return False
        keys = [_seen_key(trigger_id, delivery_id),
                f"{trigger_id}:{delivery_id}", str(delivery_id)]
        with self._lock:
            self._load_locked()
            removed = False
            for key in keys:
                if key in self._seen:
                    del self._seen[key]
                    removed = True
            if removed:
                self._save_locked()
            return removed


def _validate_pack_name(name):
    if not isinstance(name, str) or not name.strip() or name != name.strip():
        raise ValueError("pack manifest 'name' must be a non-empty string")
    if "/" in name or "\\" in name or "\x00" in name or name in (".", ".."):
        raise ValueError(f"pack name {name!r} must not contain a path separator")
    return name


def _validate_entry(entry):
    if not isinstance(entry, str) or not entry.strip():
        raise ValueError("pack manifest 'entry' must be a non-empty string")
    if "\x00" in entry:
        raise ValueError("pack manifest 'entry' must not contain NUL")
    if re.match(r"^[A-Za-z]:", entry):
        raise ValueError(f"pack entry {entry!r} must be a relative path")
    normalized = entry.replace("\\", "/")
    if normalized.startswith("/") or Path(entry).is_absolute():
        raise ValueError(f"pack entry {entry!r} must be a relative path")
    if ".." in normalized.split("/"):
        raise ValueError(f"pack entry {entry!r} must not contain '..'")
    if normalized in ("", "."):
        raise ValueError("pack manifest 'entry' must name a file")


def _validate_manifest(manifest):
    if not isinstance(manifest, dict):
        raise ValueError("pack manifest must be an object")
    for field in ("name", "version", "entry"):
        value = manifest.get(field)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"pack manifest '{field}' is required (non-empty string)")
    _validate_pack_name(manifest["name"])
    _validate_entry(manifest["entry"])
    permissions = manifest.get("permissions", [])
    if not isinstance(permissions, (list, tuple)):
        raise ValueError("pack manifest 'permissions' must be a list")
    for perm in permissions:
        if not isinstance(perm, str) or perm not in KNOWN_PERMISSIONS:
            raise ValueError(
                f"unknown pack permission {perm!r} "
                f"(known: {', '.join(sorted(KNOWN_PERMISSIONS))})")
    if "description" in manifest and manifest["description"] is not None \
            and not isinstance(manifest["description"], str):
        raise ValueError("pack manifest 'description' must be a string")
    try:
        json.dumps(manifest)
    except (TypeError, ValueError) as e:
        raise ValueError(f"pack manifest is not JSON-serializable: {e}") from e


class ConnectorRegistry:
    """Connector packs pinned by content hash, in
    ``<state_dir>/connectors/<name>.json``.

    Stored record: ``{"manifest", "content_hash", "registered_ms",
    "status"}`` (plus ``"publisher_key_id"`` when one was given at
    registration, and ``"suspend_reason"``/``"suspended_ms"`` after a
    suspension). The manifest is stored verbatim (deep copy).
    ``verify_pack`` mismatch latches ``status`` to ``"suspended"`` —
    a later matching verify does not clear the latch.
    """

    def __init__(self, state_dir):
        self.state_dir = Path(state_dir)
        self.dir = self.state_dir / "connectors"
        self._lock = threading.RLock()
        self.dir.mkdir(parents=True, exist_ok=True)

    # -- persistence --------------------------------------------------

    @staticmethod
    def _safe_pack_name(name):
        return (isinstance(name, str) and bool(name.strip())
                and name == name.strip() and "/" not in name
                and "\\" not in name and "\x00" not in name
                and name not in (".", ".."))

    def _path_for(self, name):
        return self.dir / f"{name}.json"

    def _load_pack_locked(self, name):
        """Record for ``name`` or None. Corrupt JSON -> ValueError."""
        path = self._path_for(name)
        if not path.is_file():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise ValueError(f"corrupt connector pack file {path}: {e}") from e
        if not isinstance(data, dict):
            raise ValueError(
                f"corrupt connector pack file {path}: top level is not an object")
        return data

    def _save_pack_locked(self, record):
        name = (record.get("manifest") or {}).get("name")
        if not name or not isinstance(name, str):
            raise ValueError(
                "connector pack record has no manifest name; refusing to save")
        _atomic_write_json(self._path_for(name), record)

    # -- operations -----------------------------------------------------

    def register_pack(self, manifest: dict, content_hash: str, publisher_key_id=None):
        """Validate and store a pack; returns the stored record (copy).

        Raises ``ValueError`` on: non-dict manifest; missing/blank
        ``name``/``version``/``entry``; a ``name`` or ``entry`` that is
        not a plain relative path (``..``/absolute rejected);
        ``permissions`` outside :data:`KNOWN_PERMISSIONS`;
        a non-string ``description``; or a ``content_hash`` that is
        not a 64-char sha256 hex digest.
        """
        _validate_manifest(manifest)
        if not isinstance(content_hash, str) or not _SHA256_HEX_RE.match(content_hash):
            raise ValueError("content_hash must be a sha256 hex digest (64 hex chars)")
        if publisher_key_id is not None and not isinstance(publisher_key_id, str):
            raise ValueError("publisher_key_id must be a string")
        record = {
            "manifest": copy.deepcopy(manifest),
            "content_hash": content_hash.lower(),
            "registered_ms": _now_ms(),
            "status": "registered",
        }
        if publisher_key_id is not None:
            record["publisher_key_id"] = publisher_key_id
        with self._lock:
            self._save_pack_locked(record)
        return copy.deepcopy(record)

    def list_packs(self):
        """All pack records (deep copies), sorted by pack name.
        A corrupt pack file raises ``ValueError``."""
        with self._lock:
            self.dir.mkdir(parents=True, exist_ok=True)
            records = []
            for path in sorted(self.dir.glob("*.json")):
                # Reuse the single-file loader via its stem.
                records.append(self._load_pack_locked(path.name[:-len(".json")]))
            records.sort(key=lambda r: ((r.get("manifest") or {}).get("name") or ""))
            return copy.deepcopy(records)

    def get_pack(self, name):
        """Pack record (deep copy) for ``name``, or ``None`` if unknown
        (including unsafe names, which never touch the filesystem
        outside the connectors dir). Corrupt file -> ``ValueError``."""
        if not self._safe_pack_name(name):
            return None
        with self._lock:
            record = self._load_pack_locked(name)
            return copy.deepcopy(record) if record is not None else None

    def suspend(self, name, reason=None):
        """Latch a pack to ``status="suspended"`` with ``suspend_reason``.
        Returns the updated record, or
        ``{"ok": False, "error": "NOT_FOUND"}`` for an unknown pack."""
        if not self._safe_pack_name(name):
            return {"ok": False, "error": "NOT_FOUND"}
        with self._lock:
            record = self._load_pack_locked(name)
            if record is None:
                return {"ok": False, "error": "NOT_FOUND"}
            record["status"] = "suspended"
            record["suspend_reason"] = str(reason) if reason is not None else "suspended"
            record["suspended_ms"] = _now_ms()
            self._save_pack_locked(record)
            return copy.deepcopy(record)

    def verify_pack(self, name, actual_content_bytes):
        """Recompute sha256 of ``actual_content_bytes`` and compare to
        the pinned hash. Match -> ``{"ok": True, "match": True,
        "mismatch": False, "status": <current status>, ...}`` (a
        suspended pack stays suspended). Drift -> the pack is latched
        to ``"suspended"`` and the result is ``{"ok": False,
        "match": False, "mismatch": True, "error": "CONTENT_DRIFT",
        "status": "suspended", ...}``. Unknown pack ->
        ``{"ok": False, "error": "NOT_FOUND", ...}``."""
        if not self._safe_pack_name(name):
            return {"ok": False, "error": "NOT_FOUND", "name": name,
                    "match": False, "mismatch": False, "status": None}
        # A caller bug (None / un-coercible content) is a type error,
        # NOT content drift — it must never latch a suspension.
        if actual_content_bytes is None:
            return {"ok": False, "error": "BAD_CONTENT", "name": name,
                    "match": False, "mismatch": False, "status": None}
        content = _coerce_bytes(actual_content_bytes)
        if content is None:
            return {"ok": False, "error": "BAD_CONTENT", "name": name,
                    "match": False, "mismatch": False, "status": None}
        computed = hashlib.sha256(content).hexdigest()
        with self._lock:
            record = self._load_pack_locked(name)
            if record is None:
                return {"ok": False, "error": "NOT_FOUND", "name": name,
                        "match": False, "mismatch": False, "status": None}
            pinned = str(record.get("content_hash", "")).lower()
            if hmac.compare_digest(computed, pinned):
                return {"ok": True, "match": True, "mismatch": False,
                        "name": name, "status": record.get("status"),
                        "content_hash": pinned, "computed_hash": computed,
                        "expected_hash": pinned, "actual_hash": computed}
            record["status"] = "suspended"
            record["suspend_reason"] = "content hash drift (verify_pack mismatch)"
            record["suspended_ms"] = _now_ms()
            self._save_pack_locked(record)
            return {"ok": False, "match": False, "mismatch": True,
                    "error": "CONTENT_DRIFT", "name": name,
                    "status": "suspended",
                    "reason": record["suspend_reason"],
                    "content_hash": pinned, "computed_hash": computed,
                    "expected_hash": pinned, "actual_hash": computed}
