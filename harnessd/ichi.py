"""Ichi (一): durable brain memory store.

The graph-rich layer over :mod:`harnessd.memory` (which stays a small
append-only JSONL of finished tasks).  Ichi persists facts, preferences,
task outcomes and notes plus directed links between them, in a single
JSON document under a state directory::

    <state_dir>/ichi.json  ->  {"entries": [...], "links": [...]}

Every mutation is written atomically (tempfile in the state dir +
``os.replace``) so a crash cannot leave a half-written file.

Encryption at rest: when a vault passphrase is available (env
``KYOUDAI_VAULT_PASSPHRASE`` or the desktop keyring), the whole store
payload is encrypted into the SecretsVault (entry ``ichi:store`` in
``<state_dir>/vault.json``) and ``ichi.json`` becomes a pointer file
with no entry text in it. Without a passphrase the store falls back to
plaintext JSON (honestly reported via ``custody()``/``stats()``), and an
already-encrypted store without a passphrase reads as *locked* (empty
reads, writes raise) rather than silently resetting. Secret-looking
substrings are additionally redacted on write (see ``remember``) so
secrets never enter the brain even in memory.

Entry shape::

    {"id": <uuid hex>, "text": str,
     "kind": "fact"|"preference"|"outcome"|"note",
     "tags": [str], "entities": [str],
     "created_ms": int, "updated_ms": int,
     "source": "user"|"task:<id>"|"meeting:<id>",
     "pinned": bool, "redactions": int}

Link shape::

    {"from": id, "to": id, "relation": str, "weight": float}

Stdlib only.
"""
import copy
import json
import math
import os
import re
import tempfile
import threading
import time
import uuid
from collections import Counter

try:
    from .vault import SecretsVault, VaultAuthError, get_passphrase_from_keyring
except Exception:  # noqa: BLE001 - vault optional; plaintext fallback stays honest
    SecretsVault = None  # type: ignore[assignment]
    VaultAuthError = Exception  # type: ignore[assignment,misc]

    def get_passphrase_from_keyring():  # type: ignore[no-redef]
        return None
from pathlib import Path

KINDS = ("fact", "preference", "outcome", "note")
MAX_LINK_WEIGHT = 10.0

# --- redaction patterns (order matters: Bearer/api_key first) -------------
_REDACT_PATTERNS = [
    # Bearer <token>
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=~]+", re.IGNORECASE),
    # api_key=... / api-key: ... / apikey = ... (value may be quoted)
    re.compile(
        r"""\bapi[_-]?key\s*[:=]\s*(?:"[^"]*"|'[^']*'|\S+)""",
        re.IGNORECASE,
    ),
    # sk-... (OpenAI-style keys, incl. sk-proj-...)
    re.compile(r"\bsk-[A-Za-z0-9][A-Za-z0-9_\-]{3,}"),
]
REDACTED = "[REDACTED]"

_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_CODE_SPAN_RE = re.compile(r"`([^`\n]+)`")
# Capitalized word (Alice) or acronym (NASA); phrases are runs of these.
_CAP_WORD = r"(?:[A-Z][a-z]+|[A-Z]{2,})"
_CAP_PHRASE_RE = re.compile(r"\b" + _CAP_WORD + r"(?:\s+" + _CAP_WORD + r")*\b")
# harnessd/memory.py, src/app.py, a/b/c.json ...
_PATH_RE = re.compile(r"\b(?:[\w.\-]+/)+[\w.\-]+\b")
# bare filename with a well-known extension: memory.py, ichi.json ...
_FILE_RE = re.compile(
    r"\b[\w\-]+\.(?:py|js|ts|tsx|jsx|json|md|toml|txt|rs|go)\b"
)

# Words that are capitalized only because they start a sentence; never
# entities on their own.  A phrase consisting solely of these is dropped.
_SENTENCE_STARTERS = {
    "the", "a", "an", "this", "that", "it", "he", "she", "i", "in", "on",
    "at", "for", "to", "of", "and", "but", "or", "if", "when", "while",
    "after", "before", "then", "now", "there", "here", "we", "they",
    "you", "yes", "no", "ok", "okay",
}


def _tokens(text):
    """Lowercase word tokens of length >= 2, in order."""
    return [t for t in _TOKEN_RE.findall(str(text or "").lower()) if len(t) >= 2]


def _redact(text):
    """Replace secret-looking substrings; return (new_text, count)."""
    total = 0
    out = str(text)
    for pattern in _REDACT_PATTERNS:
        out, n = pattern.subn(REDACTED, out)
        total += n
    return out, total


def _clean_str_list(values):
    """Normalize a tags/entities argument to a deduped list of strings."""
    if values is None:
        return []
    if isinstance(values, str):
        values = [values]
    out = []
    seen = set()
    for value in values or []:
        item = str(value).strip()
        if item and item not in seen:
            seen.add(item)
            out.append(item)
    return out


def extract_entities(text):
    """Auto-extract entity names from *text*, deterministically.

    Sources, in order of appearance in the text:
    ``code``-spanned tokens, file paths, and capitalized phrases
    (``Alice Chen``, ``NASA``).  Single capitalized words that are
    mere sentence starters (``The``, ``This`` ...) are dropped, as are
    phrases made up only of such words.  Duplicates keep first-seen
    spelling/order.
    """
    found = []  # (position, name)

    for match in _CODE_SPAN_RE.finditer(text):
        name = match.group(1).strip()
        if name:
            found.append((match.start(1), name))

    path_spans = []
    for match in _PATH_RE.finditer(text):
        path_spans.append(match.span())
        found.append((match.start(), match.group(0)))
    for match in _FILE_RE.finditer(text):
        # Already captured as part of a longer path.
        if any(start <= match.start() and match.end() <= end
               for start, end in path_spans):
            continue
        found.append((match.start(), match.group(0)))

    for match in _CAP_PHRASE_RE.finditer(text):
        phrase = match.group(0)
        words = phrase.split()
        # Drop "The ..." starters but keep a trailing real name, e.g.
        # "The Alice Project" -> keep "Alice Project" only if the rest
        # is itself capitalized (it is, by construction).
        while words and words[0].lower() in _SENTENCE_STARTERS:
            words = words[1:]
        if not words:
            continue
        if len(words) == 1 and words[0].lower() in _SENTENCE_STARTERS:
            continue
        name = " ".join(words)
        # Position of the (possibly trimmed) phrase in the text.
        pos = match.start() + (len(phrase) - len(name))
        found.append((pos, name))

    found.sort(key=lambda item: item[0])
    out = []
    seen = set()
    for _pos, name in found:
        if name.strip("[]").upper() == "REDACTED":
            continue
        key = name.lower()
        if key not in seen:
            seen.add(key)
            out.append(name)
    return out


class IchiStore:
    """Durable memory store persisted as ``<state_dir>/ichi.json``.

    The file is the source of truth: every public operation reloads
    it first (like ``MemoryStore`` re-reads its JSONL), so interleaved
    instances on the same state dir never clobber each other's writes.
    """

    def __init__(self, state_dir):
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.path = self.state_dir / "ichi.json"
        self._lock = threading.RLock()
        self._entries = []
        self._links = []
        self._last_ts = 0
        self._locked = False
        self._vault_obj = None
        self._vault_pw = None
        self._load()

    # -- persistence -----------------------------------------------------

    def _ichi_passphrase(self):
        try:
            from .vault import get_configured_passphrase
            return get_configured_passphrase()
        except Exception:  # noqa: BLE001
            return os.environ.get("KYOUDAI_VAULT_PASSPHRASE") \
                or get_passphrase_from_keyring()

    def _vault(self):
        if SecretsVault is None:
            return None
        pw = self._ichi_passphrase()
        if not pw:
            return None
        if self._vault_obj is None or self._vault_pw != pw:
            self._vault_obj = SecretsVault(self.state_dir / "vault.json", pw)
            self._vault_pw = pw
        return self._vault_obj

    def custody(self):
        """``vault`` | ``plaintext`` | ``locked`` — how the store rests now."""
        if getattr(self, "_locked", False):
            return "locked"
        return "vault" if self._vault() is not None else "plaintext"

    def _load(self):
        """(Re)load entries/links from disk; missing/corrupt -> empty.
        Encrypted pointer files decrypt through the vault; an encrypted
        store without a passphrase sets ``_locked`` (reads empty, writes
        raise in ``_save``) instead of silently discarding memory."""
        entries, links = [], []
        self._locked = False
        raw = None
        try:
            file_data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            file_data = None
        if isinstance(file_data, dict) and file_data.get("encrypted"):
            vault = self._vault()
            if vault is None:
                self._locked = True
            else:
                try:
                    payload_text = vault.get("ichi:store")
                    raw = json.loads(payload_text) if payload_text else None
                except (VaultAuthError, ValueError):
                    self._locked = True
                    raw = None
        elif isinstance(file_data, dict):
            raw = file_data
        if isinstance(raw, dict):
            if isinstance(raw.get("entries"), list):
                entries = [self._normalize_entry(e) for e in raw["entries"]
                           if isinstance(e, dict) and e.get("id")]
            if isinstance(raw.get("links"), list):
                links = [self._normalize_link(link) for link in raw["links"]
                         if isinstance(link, dict)
                         and link.get("from") and link.get("to")]
        self._entries = entries
        self._links = links
        self._last_ts = max(
            [int(e.get("updated_ms") or 0) for e in entries]
            + [int(e.get("created_ms") or 0) for e in entries]
            + [0]
        )
        return entries, links

    @staticmethod
    def _normalize_entry(entry):
        out = dict(entry)
        out["id"] = str(out.get("id") or "")
        out["text"] = str(out.get("text") or "")
        out["kind"] = out.get("kind") if out.get("kind") in KINDS else "note"
        out["tags"] = _clean_str_list(out.get("tags"))
        out["entities"] = _clean_str_list(out.get("entities"))
        out["created_ms"] = int(out.get("created_ms") or 0)
        out["updated_ms"] = int(out.get("updated_ms") or out["created_ms"])
        out["source"] = str(out.get("source") or "user")
        out["pinned"] = bool(out.get("pinned"))
        try:
            out["redactions"] = int(out.get("redactions") or 0)
        except (TypeError, ValueError):
            out["redactions"] = 0
        return out

    @staticmethod
    def _normalize_link(link):
        try:
            weight = float(link.get("weight", 1.0))
        except (TypeError, ValueError):
            weight = 1.0
        return {
            "from": str(link.get("from") or ""),
            "to": str(link.get("to") or ""),
            "relation": str(link.get("relation") or ""),
            "weight": weight,
        }

    def _write_pointer_or_payload(self, payload):
        """Atomically rewrite ichi.json with the given JSON document."""
        fd, tmp_name = tempfile.mkstemp(
            dir=str(self.state_dir), prefix=".ichi-", suffix=".tmp"
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=1,
                          sort_keys=False)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_name, self.path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise

    def _save(self):
        """Persist the in-memory state.

        With a vault passphrase available the payload is encrypted into
        the vault (``ichi:store``) and ichi.json becomes a pointer with
        no entry text. Without one, plaintext JSON (legacy behavior).
        A locked (encrypted, no passphrase) store refuses writes."""
        payload = {"entries": self._entries, "links": self._links}
        vault = self._vault()
        if vault is not None:
            vault.set("ichi:store", json.dumps(payload, ensure_ascii=False))
            self._write_pointer_or_payload(
                {"encrypted": True, "custody": "vault", "entry": "ichi:store"})
            return
        if getattr(self, "_locked", False):
            raise RuntimeError(
                "ichi locked: store is encrypted but no vault passphrase "
                "is configured (set KYOUDAI_VAULT_PASSPHRASE or keyring)")
        self._write_pointer_or_payload(payload)

    def _now_ms(self):
        """Wall-clock ms, strictly greater than any timestamp used yet.

        Guarantees recency ordering matches insertion order even when
        several entries are created within the same millisecond (and
        across instances reopening the same state dir).
        """
        now = int(time.time() * 1000)
        if now <= self._last_ts:
            now = self._last_ts + 1
        self._last_ts = now
        return now

    # -- writes ----------------------------------------------------------

    def remember(self, text, kind="fact", tags=None, entities=None,
                 source="user", pinned=False):
        """Store a new entry and return a copy of it.

        Secret-looking substrings in *text* (``sk-...``, ``Bearer ...``,
        ``api_key=...``) are replaced with ``[REDACTED]`` before saving;
        the number replaced is recorded as ``entry["redactions"]``.
        Explicit tags/entities are redacted the same way.  When
        *entities* is None they are auto-extracted from the (redacted)
        text; pass ``[]`` to store none.
        """
        text = str(text or "").strip()
        if not text:
            raise ValueError("remember() requires non-empty text")
        if kind not in KINDS:
            raise ValueError(
                "kind must be one of %r, got %r" % (list(KINDS), kind))

        redactions = 0
        text, n = _redact(text)
        redactions += n

        clean_tags = []
        for tag in _clean_str_list(tags):
            tag, n = _redact(tag)
            redactions += n
            if tag and tag != REDACTED and tag not in clean_tags:
                clean_tags.append(tag)

        if entities is None:
            clean_entities = extract_entities(text)
        else:
            clean_entities = []
            for entity in _clean_str_list(entities):
                entity, n = _redact(entity)
                redactions += n
                if entity and entity != REDACTED and entity not in clean_entities:
                    clean_entities.append(entity)

        with self._lock:
            self._load()
            now = self._now_ms()
            entry = {
                "id": uuid.uuid4().hex,
                "text": text,
                "kind": kind,
                "tags": clean_tags,
                "entities": clean_entities,
                "created_ms": now,
                "updated_ms": now,
                "source": str(source or "user"),
                "pinned": bool(pinned),
                "redactions": redactions,
            }
            self._entries.append(entry)
            self._save()
            return copy.deepcopy(entry)

    def link(self, a_id, b_id, relation, weight=1.0):
        """Add/update a directed link; return a copy of the link.

        Dedupes on ``(from, to, relation)``: repeat links sum their
        weights, capped at :data:`MAX_LINK_WEIGHT`.  Raises
        ``KeyError`` if either entry id is unknown and ``ValueError``
        for an empty relation.
        """
        relation = str(relation or "").strip()
        if not relation:
            raise ValueError("link() requires a non-empty relation")
        try:
            weight = float(weight)
        except (TypeError, ValueError):
            raise ValueError("link weight must be a number") from None
        if weight < 0 or math.isnan(weight) or math.isinf(weight):
            raise ValueError("link weight must be a finite number >= 0")

        with self._lock:
            self._load()
            known = {e["id"] for e in self._entries}
            for entry_id in (a_id, b_id):
                if entry_id not in known:
                    raise KeyError("unknown entry id: %r" % (entry_id,))
            for existing in self._links:
                if (existing["from"] == a_id and existing["to"] == b_id
                        and existing["relation"] == relation):
                    existing["weight"] = min(
                        MAX_LINK_WEIGHT, existing["weight"] + weight)
                    self._save()
                    return copy.deepcopy(existing)
            link = {"from": a_id, "to": b_id, "relation": relation,
                    "weight": min(MAX_LINK_WEIGHT, weight)}
            self._links.append(link)
            self._save()
            return copy.deepcopy(link)

    def pin(self, entry_id, pinned=True):
        """Set the pinned flag; return a copy of the entry or ``None``."""
        with self._lock:
            self._load()
            for entry in self._entries:
                if entry["id"] == entry_id:
                    entry["pinned"] = bool(pinned)
                    entry["updated_ms"] = self._now_ms()
                    self._save()
                    return copy.deepcopy(entry)
            return None

    def forget(self, entry_id):
        """Remove an entry and every link touching it.

        Returns ``True`` if an entry was removed, else ``False``.
        """
        with self._lock:
            self._load()
            before = len(self._entries)
            self._entries = [e for e in self._entries if e["id"] != entry_id]
            if len(self._entries) == before:
                return False
            self._links = [
                link for link in self._links
                if link["from"] != entry_id and link["to"] != entry_id
            ]
            self._save()
            return True

    # -- reads -----------------------------------------------------------

    def get(self, entry_id):
        """Return a copy of the entry with *entry_id*, or ``None``."""
        with self._lock:
            self._load()
            for entry in self._entries:
                if entry["id"] == entry_id:
                    return copy.deepcopy(entry)
            return None

    def list_entries(self, kind=None, tag=None):
        """Entries in insertion order, optionally filtered.

        *kind* matches exactly; *tag* matches case-insensitively.
        """
        with self._lock:
            self._load()
            out = []
            for entry in self._entries:
                if kind is not None and entry["kind"] != kind:
                    continue
                if tag is not None:
                    wanted = str(tag).strip().lower()
                    if wanted not in [t.lower() for t in entry["tags"]]:
                        continue
                out.append(copy.deepcopy(entry))
            return out

    def list_links(self):
        """All directed links, in insertion order (copies)."""
        with self._lock:
            self._load()
            return copy.deepcopy(self._links)

    def recall(self, query, limit=10):
        """Scored retrieval: ``[{"entry": entry, "score": float}]``.

        Score = capped term-frequency overlap with the query tokens
        + 5.0 per exact tag match + 10.0 per exact entity match
        + 4.0 if pinned + a recency decay in [0, 1] (relative to the
        newest entry in the store, so results are deterministic and
        independent of the wall clock).  Entries with no token/tag/
        entity match are excluded for a non-empty query.  An empty
        query returns everything, pinned first then most recent.
        Ties break by ``updated_ms`` descending, then id ascending.
        """
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            limit = 10
        if limit <= 0:
            return []

        query_text = str(query or "")
        query_lower = query_text.lower()
        query_terms = []
        seen_terms = set()
        for token in _tokens(query_text):
            if token not in seen_terms:
                seen_terms.add(token)
                query_terms.append(token)
        query_token_set = set(query_terms)

        with self._lock:
            self._load()
            entries = copy.deepcopy(self._entries)
        if not entries:
            return []

        newest = max(e["updated_ms"] for e in entries)
        day_ms = 24 * 60 * 60 * 1000

        def recency(entry):
            age_days = max(0, newest - entry["updated_ms"]) / day_ms
            return 1.0 / (1.0 + age_days)

        def phrase_or_token_hit(values):
            hits = 0
            for value in values or []:
                needle = str(value).strip().lower()
                if not needle:
                    continue
                if needle in query_lower:
                    hits += 1
                elif query_token_set.intersection(_tokens(needle)):
                    hits += 1
            return hits

        scored = []
        for entry in entries:
            score = recency(entry)
            if entry["pinned"]:
                score += 4.0
            if query_terms or query_lower.strip():
                base = 0.0
                text_counts = Counter(_tokens(entry["text"]))
                for term in query_terms:
                    base += min(text_counts.get(term, 0), 5)
                base += 5.0 * phrase_or_token_hit(entry["tags"])
                base += 10.0 * phrase_or_token_hit(entry["entities"])
                if base <= 0:
                    continue
                score += base
            scored.append((score, entry))

        scored.sort(key=lambda item: (-item[0], -item[1]["updated_ms"],
                                      item[1]["id"]))
        return [{"entry": copy.deepcopy(entry), "score": float(score)}
                for score, entry in scored[:limit]]

    def stats(self):
        """``{entries, links, kinds, last_updated_ms}`` from disk state.

        Reloads ``ichi.json`` first, so the counts reflect what is
        actually persisted (never a stale in-memory tally).
        """
        with self._lock:
            entries, links = self._load()
            kinds = {}
            for entry in entries:
                kinds[entry["kind"]] = kinds.get(entry["kind"], 0) + 1
            return {
                "entries": len(entries),
                "links": len(links),
                "kinds": kinds,
                "custody": self.custody(),
                "last_updated_ms": max(
                    [e["updated_ms"] for e in entries] + [0]),
            }
