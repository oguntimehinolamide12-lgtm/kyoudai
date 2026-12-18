"""User attachments: ingested as hashed/redacted TEXT artifacts.

Images are metadata-only here: the image *kind and dimensions* may reach
the model, pixel data never does. Image bytes still go to the CAS (via the
injected ``cas_put``) so a human/UI can fetch them; this module itself only
retains the record (hash, size, sanitized name, redacted preview or image
header info) in memory. Nothing in a record is ever derived from pixels.

Detection is by magic bytes / decodability, not by a caller-claimed
content type, so an image mislabelled as text cannot leak pixels into a
text preview: known image magics are classified ``image`` first, text is
only text if it strictly decodes as UTF-8 without control/NUL bytes, and
everything else is ``binary`` (no preview at all).

Stdlib only.
"""
import hashlib
import re
import struct
import threading
from pathlib import Path

PREVIEW_CHARS = 2000
DEFAULT_MAX_BYTES = 10 * 1024 * 1024

# Same secret shapes as harnessd.browser_pilot.redact_text, but every
# redaction collapses to the single token "[REDACTED]".
_REDACT = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{8,}"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}"), "[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "[REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|api[_-]?key|secret|access[_-]?token|authorization)\b(\s*[:=]\s*)\S+"),
     r"\1\2[REDACTED]"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._\-]+"), "Bearer [REDACTED]"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[REDACTED]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[REDACTED]"),
]

_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_GIF_SIGS = (b"GIF87a", b"GIF89a")
_JPEG_SOF = frozenset(
    [0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF])


def redact_text(s):
    """Replace secret-looking strings (passwords, keys, bearer tokens,
    emails, card-like numbers) with ``[REDACTED]``."""
    out = str(s or "")
    for pat, repl in _REDACT:
        out = pat.sub(repl, out)
    return out


def _sanitize_name(name):
    """Basename only, both POSIX and Windows separators; never '', '.', '..'."""
    raw = str(name or "").replace("\x00", "").replace("\\", "/")
    base = raw.rstrip("/").rsplit("/", 1)[-1].strip()
    if base in ("", ".", ".."):
        return "attachment"
    return base


def _image_info(data):
    """(format, width, height) from headers only, or None if not an image.

    Width/height are None when the magic matches but the header is
    truncated -- we report the format honestly rather than inventing dims.
    """
    if data[:8] == _PNG_SIG:
        if len(data) >= 24 and data[12:16] == b"IHDR":
            w, h = struct.unpack(">II", data[16:24])
            return ("PNG", w, h)
        return ("PNG", None, None)
    if data[:6] in _GIF_SIGS:
        if len(data) >= 10:
            w, h = struct.unpack("<HH", data[6:10])
            return ("GIF", w, h)
        return ("GIF", None, None)
    if data[:2] == b"\xff\xd8":
        return _jpeg_info(data)
    return None


def _jpeg_info(data):
    pos = 2
    n = len(data)
    while pos + 1 < n:
        if data[pos] != 0xFF:
            pos += 1
            continue
        j = pos + 1
        while j < n and data[j] == 0xFF:  # padding FFs before a marker
            j += 1
        if j >= n:
            break
        marker = data[j]
        if marker in (0xD9, 0xDA):  # EOI / SOS: no frame header forthcoming
            break
        if marker == 0x01 or 0xD0 <= marker <= 0xD8:  # standalone markers
            pos = j + 1
            continue
        if j + 2 >= n:
            break
        seglen = struct.unpack(">H", data[j + 1:j + 3])[0]
        if seglen < 2:
            break
        if marker in _JPEG_SOF:
            # payload: precision(1) height(2) width(2), big-endian
            if j + 3 + 5 <= n and j + 3 + 5 <= j + 1 + seglen:
                h, w = struct.unpack(">HH", data[j + 4:j + 8])
                return ("JPEG", w, h)
            return ("JPEG", None, None)
        nxt = j + 1 + seglen
        if nxt <= pos:
            break
        pos = nxt
    return ("JPEG", None, None)


def _decode_text(data):
    """Strict UTF-8 text with no NUL/control bytes (except \\t\\n\\r\\f\\v),
    else None (i.e. binary)."""
    if b"\x00" in data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    for ch in text:
        o = ord(ch)
        if o == 0x7F or (o < 0x20 and ch not in "\t\n\r\f\v"):
            return None
    return text


class AttachmentStore:
    """In-memory attachment records over an injectable CAS put.

    ``cas_put(bytes) -> hash`` is the kernel's ``Cas.put`` in wiring; a
    fake recording callable works in tests. ``ledger_sink`` if given is
    called as ``ledger_sink("attachment.ingested", name, {"sha256": ...,
    "size": ..., "kind": ...})`` on every successful ingest.
    """

    def __init__(self, cas_put=None, ledger_sink=None, max_bytes=DEFAULT_MAX_BYTES):
        if int(max_bytes) <= 0:
            raise ValueError("max_bytes must be positive")
        self._cas_put = cas_put
        self._ledger_sink = ledger_sink
        self.max_bytes = int(max_bytes)
        self._records = {}
        self._lock = threading.Lock()

    # -- ingest ---------------------------------------------------------
    def ingest(self, name, data, content_type=None):
        """Ingest ``data`` bytes; returns the record dict.

        Record: {id, name, size, sha256, kind, text_preview, image_info,
        truncated_preview, cas_hash}. ``content_type`` is accepted for the
        caller's convenience but never trusted for classification (see
        module docstring) -- magic bytes are.
        Raises ValueError on empty or oversize data (before any CAS write).
        """
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("data must be bytes")
        data = bytes(data)
        if not data:
            raise ValueError("empty attachment")
        if len(data) > self.max_bytes:
            raise ValueError(
                f"attachment too large: {len(data)} bytes exceeds limit {self.max_bytes}")

        sha256 = hashlib.sha256(data).hexdigest()
        # Duplicate content: return the existing record without re-paying
        # CAS writes or ledger-sink calls (and without losing its error state).
        with self._lock:
            _existing = self._records.get(sha256[:16])
            if _existing is not None and _existing.get("sha256") == sha256:
                return self._copy(_existing)
        safe_name = _sanitize_name(name)

        img = _image_info(data)
        if img is not None:
            kind = "image"
            text_preview = None
            image_info = {"format": img[0], "width": img[1], "height": img[2]}
            truncated = False
        else:
            text = _decode_text(data)
            if text is not None:
                kind = "text"
                redacted = redact_text(text)
                text_preview = redacted[:PREVIEW_CHARS]
                truncated = len(redacted) > PREVIEW_CHARS
            else:
                kind = "binary"
                text_preview = None
                truncated = False
            image_info = None

        if self._cas_put is not None:
            cas_hash = self._cas_put(data)
            cas_hash = str(cas_hash) if cas_hash else sha256
        else:
            cas_hash = sha256

        sink_error = None
        if self._ledger_sink is not None:
            try:
                self._ledger_sink("attachment.ingested", safe_name,
                                  {"sha256": sha256, "size": len(data), "kind": kind})
            except Exception as exc:  # noqa: BLE001 - record must survive sink failure
                sink_error = f"{type(exc).__name__}: {exc}"[:200]

        record = {
            "id": sha256[:16],
            "name": safe_name,
            "size": len(data),
            "sha256": sha256,
            "kind": kind,
            "text_preview": text_preview,
            "image_info": image_info,
            "truncated_preview": bool(truncated),
            "cas_hash": cas_hash,
        }
        if sink_error:
            record["ledger_sink_error"] = sink_error
        with self._lock:
            if record["id"] in self._records:
                # Same content re-ingested: keep the first record (stable
                # name/id), don't thrash identity on duplicate uploads.
                return self._copy(self._records[record["id"]])
            self._records[record["id"]] = record
            while len(self._records) > 500:
                self._records.pop(next(iter(self._records)))
        return self._copy(record)

    def ingest_path(self, path, root=None):
        """Read and ingest a file, optionally confined under ``root``.

        The path is fully resolved (symlinks included) and must stay under
        the resolved root when one is given, else ValueError. The file is
        read with a hard cap of ``max_bytes + 1`` bytes unsigned -- an
        oversize file is rejected by :meth:`ingest` without ever loading
        more than that into memory.
        """
        p = Path(path)
        if root is not None:
            root_resolved = Path(root).resolve()
            candidate = p if p.is_absolute() else root_resolved / p
            resolved = candidate.resolve()
            if resolved != root_resolved and root_resolved not in resolved.parents:
                raise ValueError(f"path escapes root: {path!r}")
        else:
            resolved = p.resolve()
        if not resolved.exists():
            raise FileNotFoundError(f"no such file: {path!r}")
        if not resolved.is_file():
            raise ValueError(f"not a regular file: {path!r}")

        chunks = []
        remaining = self.max_bytes + 1
        with open(resolved, "rb") as f:
            while remaining > 0:
                chunk = f.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                chunks.append(chunk)
                remaining -= len(chunk)
        return self.ingest(resolved.name, b"".join(chunks))

    # -- access ---------------------------------------------------------
    @staticmethod
    def _copy(record):
        out = dict(record)
        if isinstance(out.get("image_info"), dict):
            out["image_info"] = dict(out["image_info"])
        return out

    def list(self):
        """All records (copies), in ingest order."""
        with self._lock:
            return [self._copy(r) for r in self._records.values()]

    def get(self, record_id):
        """Record copy by id, or None if unknown."""
        with self._lock:
            rec = self._records.get(record_id)
            return self._copy(rec) if rec is not None else None

    def get_text(self, record_id):
        """Text preview for a text record; None for image/binary/unknown.

        Images have no text here by design -- pixels never become text.
        """
        rec = self.get(record_id)
        return rec["text_preview"] if rec is not None else None
