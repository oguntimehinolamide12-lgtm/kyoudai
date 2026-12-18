"""Dependency-free feature-hashed lexical-semantic search for Kyoudai.

This module complements the exact/lexical search in
:mod:`harnessd.intel`; it does not replace it.  It is honestly labelled
"feature-hashed lexical-semantic": there are no transformer embeddings,
no external model, and no learned word vectors here.

Approach
--------
Text is tokenised into features:

* word unigrams (full tokens and identifier sub-tokens),
* word bigrams over the identifier-split sub-token stream, and
* character 3-, 4- and 5-grams over sub-tokens (and over sub-tokens
  joined together, so ``retry_connect`` and ``retryConnect`` meet).

Identifiers are split on ``snake_case``, ``camelCase``/``PascalCase``
(including acronym boundaries such as ``HTTPSConnection``) and
letter/digit boundaries.  Every feature is hashed with SHA-256 into a
fixed dictionary of ``dim`` slots (512 by default) with a signed hash,
accumulated into a sparse vector, and L2-normalised.  Hashing is
deterministic across runs and processes -- Python's salted ``hash()``
is never used.  Similarity is cosine similarity over the sparse
vectors.

What this buys, and what it does not
------------------------------------
Char n-grams make retrieval typo-tolerant (``databse conection``
still matches a file about databases/connections) and identifier
splitting makes ``retryConnect`` match ``retry_connect``.  There is
no true synonymy: ``db`` does not mean ``database`` unless the texts
also share char n-grams, sub-tokens, or hash collisions, and unrelated
concepts that merely share character sequences can score spuriously.
Hashing into 512 dimensions also introduces collisions between
unrelated features.  That is why :meth:`SemanticIndex.search_abstain`
exists: when the best score is weak or ambiguous it abstains instead
of guessing.

Only the Python standard library is used.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import time
from functools import lru_cache
from pathlib import Path

__all__ = [
    "DEFAULT_DIM",
    "INDEX_VERSION",
    "EXCLUDE_DIRS",
    "BINARY_EXTENSIONS",
    "ABSTAIN_MIN_SCORE",
    "ABSTAIN_AMBIGUITY_MARGIN",
    "ABSTAIN_AMBIGUITY_TOP",
    "embed",
    "cosine",
    "SemanticIndex",
    "hybrid",
]

#: On-disk index format version written by :meth:`SemanticIndex.save`.
INDEX_VERSION = 1

#: Default embedding dimension.
DEFAULT_DIM = 512

#: Directories never walked by :meth:`SemanticIndex.build`.
EXCLUDE_DIRS = {".git", "__pycache__", "node_modules", "archive"}
# Excluded only at the index root (runtime state), indexable deeper
# (e.g. a package-local data/ directory is legitimate source).
ROOT_EXCLUDE_DIRS = {"data", "backups"}

#: File extensions treated as binary without inspecting content.
BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".tif",
    ".tiff", ".pdf", ".zip", ".gz", ".tgz", ".bz2", ".xz", ".7z",
    ".tar", ".rar", ".bin", ".exe", ".dll", ".so", ".dylib", ".pyc",
    ".pyo", ".class", ".jar", ".war", ".woff", ".woff2", ".ttf", ".otf",
    ".eot", ".mp3", ".mp4", ".mov", ".avi", ".mkv", ".wav", ".flac",
    ".ogg", ".sqlite", ".sqlite3", ".db", ".pickle", ".pkl", ".npy",
    ".npz", ".parquet", ".wasm",
}

#: Reciprocal-rank-fusion constant, matching ``harnessd.intel``.
_RRF_K = 60

#: Feature weights.  Char n-grams are down-weighted so the (many)
#: character features of a long word do not drown out word unigrams,
#: while still carrying enough signal for typo tolerance.
_WORD_WEIGHT = 1.0
_BIGRAM_WEIGHT = 0.8
_CHAR_WEIGHT = 0.35

#: Abstention thresholds used by :meth:`SemanticIndex.search_abstain`.
#: Abstain when the top score is below ``ABSTAIN_MIN_SCORE`` (0.08), or
#: when the margin between the top two scores is below
#: ``ABSTAIN_AMBIGUITY_MARGIN`` (0.02) while the top score is below
#: ``ABSTAIN_AMBIGUITY_TOP`` (0.15).  A clear winner at a modest score
#: (>= 0.08 with a comfortable margin, or any score >= 0.15) is returned.
#: These are deliberately conservative: abstention over guessing.
ABSTAIN_MIN_SCORE = 0.08
ABSTAIN_AMBIGUITY_MARGIN = 0.02
ABSTAIN_AMBIGUITY_TOP = 0.15

_TOKEN_RE = re.compile(r"[A-Za-z0-9_$]+")
_IDENT_PART_RE = re.compile(
    r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+"
)
_PREVIEW_LEN = 200


# ---------------------------------------------------------------------------
# Feature extraction and hashing
# ---------------------------------------------------------------------------


def _split_identifier(token: str) -> list:
    """Split *token* into identifier sub-tokens, lowercased.

    Splits on underscores/non-alphanumerics, camelCase/PascalCase
    boundaries (including acronym boundaries), and letter/digit
    transitions: ``retryConnect`` -> ``[retry, connect]``,
    ``retry_connect`` -> ``[retry, connect]``,
    ``HTTPSConnection`` -> ``[https, connection]``.
    """
    parts = []
    for chunk in re.split(r"[^A-Za-z0-9]+", token):
        if not chunk:
            continue
        for piece in _IDENT_PART_RE.findall(chunk):
            lowered = piece.lower()
            if lowered:
                parts.append(lowered)
    return parts


def _char_features(word: str, feats: dict, weight: float = _CHAR_WEIGHT) -> None:
    for size in (3, 4, 5):
        if len(word) < size:
            continue
        for start in range(len(word) - size + 1):
            feature = "c{}:{}".format(size, word[start : start + size])
            feats[feature] = feats.get(feature, 0.0) + weight


def _features(text) -> dict:
    """Return ``{feature: weighted_count}`` for *text*."""
    if text is None:
        return {}
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", errors="ignore")
    else:
        text = str(text)
    feats: dict = {}
    for line in text.splitlines():
        sub_seq = []  # identifier-split sub-tokens on this line, for bigrams
        for raw in _TOKEN_RE.findall(line):
            full = raw.lower()
            feats["w:" + full] = feats.get("w:" + full, 0.0) + _WORD_WEIGHT
            subs = _split_identifier(raw)
            if not subs:
                continue
            joined = "".join(subs)
            if joined and joined != full:
                feats["w:" + joined] = (
                    feats.get("w:" + joined, 0.0) + _WORD_WEIGHT
                )
            for sub in subs:
                if sub != full and sub != joined:
                    feats["w:" + sub] = (
                        feats.get("w:" + sub, 0.0) + _WORD_WEIGHT
                    )
                _char_features(sub, feats)
                sub_seq.append(sub)
            if len(subs) > 1 and joined:
                # e.g. "retryconnect" char grams bridge snake/camel forms.
                _char_features(joined, feats)
        for first, second in zip(sub_seq, sub_seq[1:]):
            feature = "b:{} {}".format(first, second)
            feats[feature] = feats.get(feature, 0.0) + _BIGRAM_WEIGHT
    return feats


@lru_cache(maxsize=131072)
def _hash_feature(feature: str, dim: int):
    """Deterministically map *feature* to ``(slot, sign)`` via SHA-256."""
    digest = hashlib.sha256(feature.encode("utf-8")).digest()
    slot = int.from_bytes(digest[:8], "little") % dim
    sign = 1 if digest[8] % 2 == 0 else -1
    return slot, sign


def _validate_dim(dim) -> int:
    try:
        value = int(dim)
    except (TypeError, ValueError):
        raise ValueError("dim must be a positive integer") from None
    if value <= 0:
        raise ValueError("dim must be a positive integer")
    return value


def embed(text, dim=DEFAULT_DIM) -> dict:
    """Embed *text* as a sparse, L2-normalised feature-hashed vector.

    Returns ``dict[int, float]`` mapping slot indices in ``[0, dim)``
    to weights.  Pure and deterministic: the same text and dim always
    produce the same vector, in this and in other processes.  Empty
    (or featureless) text embeds to ``{}``.
    """
    dim = _validate_dim(dim)
    vector: dict = {}
    for feature, count in _features(text).items():
        slot, sign = _hash_feature(feature, dim)
        vector[slot] = vector.get(slot, 0.0) + sign * count
    vector = {slot: value for slot, value in vector.items() if value != 0.0}
    if not vector:
        return {}
    norm = math.sqrt(sum(value * value for value in vector.values()))
    if norm == 0.0:
        return {}
    return {
        slot: value / norm for slot, value in sorted(vector.items())
    }


def cosine(a: dict, b: dict) -> float:
    """Cosine similarity of sparse vectors *a* and *b*.

    Empty or zero vectors score 0.0.  The result is clamped to
    ``[-1.0, 1.0]`` to hide floating-point overshoot for identical
    vectors.
    """
    if not a or not b:
        return 0.0
    if len(a) > len(b):
        a, b = b, a
    dot = 0.0
    for slot, value in a.items():
        other = b.get(slot)
        if other is not None:
            dot += value * other
    norm_a = math.sqrt(sum(value * value for value in a.values()))
    norm_b = math.sqrt(sum(value * value for value in b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return max(-1.0, min(1.0, dot / (norm_a * norm_b)))


# ---------------------------------------------------------------------------
# Index
# ---------------------------------------------------------------------------


def _preview(text: str) -> str:
    """First non-empty line of *text*, stripped, redacted, capped at 200 chars."""
    for line in text.splitlines():
        stripped = line.strip()
        if stripped:
            try:
                from .browser_pilot import redact_text as _redact
                stripped = _redact(stripped)
            except Exception:  # noqa: BLE001
                pass
            return stripped[:_PREVIEW_LEN]
    return ""


def _coerce_limit(limit, default=10):
    try:
        value = int(limit)
    except (TypeError, ValueError):
        return default
    return value


class SemanticIndex:
    """Feature-hashed lexical-semantic index over a directory tree.

    ``root`` is walked by :meth:`build` (sorted order, skipping
    :data:`EXCLUDE_DIRS`, binary files, undecodable files, and files
    over ``max_file_bytes``; at most ``max_files`` files are indexed).
    The embedding input for a file is its relative path followed by
    its text, so filename tokens are searchable too.  Calling
    :meth:`search`/:meth:`search_abstain`/:meth:`hybrid` before an
    explicit :meth:`build` builds the index lazily.
    """

    def __init__(self, root, max_files=400, max_file_bytes=200_000, dim=DEFAULT_DIM):
        self.root = Path(root) if root is not None else Path(".")
        self.dim = _validate_dim(dim)
        self.max_files = None if max_files is None else _coerce_limit(max_files, 400)
        if self.max_files is not None and self.max_files < 0:
            self.max_files = 0
        self.max_file_bytes = (
            None
            if max_file_bytes is None
            else _coerce_limit(max_file_bytes, 200_000)
        )
        self._entries: list = []
        self._built = False
        self._built_ms = 0

    @property
    def entries(self) -> list:
        """Indexed entries: ``[{"path", "vector", "preview"}]``."""
        return list(self._entries)

    # -- building ---------------------------------------------------------

    def build(self):
        """Walk ``root`` and (re)build the index.  Returns ``self``."""
        started = time.perf_counter()
        entries = []
        root_path = self.root
        if root_path.is_dir():
            collected = []
            for dirpath, dirnames, filenames in os.walk(root_path):
                _at_root = Path(dirpath) == root_path
                dirnames[:] = sorted(
                    d for d in dirnames if d not in EXCLUDE_DIRS
                    and not (_at_root and d in ROOT_EXCLUDE_DIRS)
                )
                for filename in sorted(filenames):
                    full = Path(dirpath) / filename
                    try:
                        rel = full.relative_to(root_path).as_posix()
                    except ValueError:
                        rel = os.path.relpath(full, root_path).replace(
                            os.sep, "/"
                        )
                    collected.append((full, rel))
            collected.sort(key=lambda item: item[1])
            for full, rel in collected:
                if (
                    self.max_files is not None
                    and len(entries) >= self.max_files
                ):
                    break
                if Path(rel).suffix.lower() in BINARY_EXTENSIONS:
                    continue
                if full.is_symlink():
                    continue  # never index through links to files outside root
                try:
                    size = os.path.getsize(full)
                except OSError:
                    continue
                if self.max_file_bytes is not None and size > self.max_file_bytes:
                    continue
                try:
                    # O_NOFOLLOW: a symlink swapped in after the is_symlink
                    # check must fail (ELOOP), never be followed (TOCTOU).
                    _fd = os.open(full, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
                    with os.fdopen(_fd, "rb") as _fh:
                        data = _fh.read(self.max_file_bytes + 1) \
                            if self.max_file_bytes is not None else _fh.read()
                except OSError:
                    continue
                if (
                    self.max_file_bytes is not None
                    and len(data) > self.max_file_bytes
                ):
                    continue
                if b"\x00" in data:
                    continue  # binary content sniff (whole capped file)
                try:
                    text = data.decode("utf-8")
                except UnicodeDecodeError:
                    continue
                vector = embed("{}\n{}".format(rel, text), dim=self.dim)
                entries.append(
                    {
                        "path": rel,
                        "vector": vector,
                        "preview": _preview(text),
                    }
                )
        self._entries = entries
        self._built = True
        self._built_ms = int((time.perf_counter() - started) * 1000)
        return self

    def _ensure_built(self) -> None:
        if not self._built:
            self.build()

    def stats(self) -> dict:
        """``{"files_indexed", "dim", "total_vector_terms", "built_ms"}``."""
        return {
            "files_indexed": len(self._entries),
            "dim": self.dim,
            "total_vector_terms": sum(
                len(entry["vector"]) for entry in self._entries
            ),
            "built_ms": self._built_ms,
        }

    # -- searching --------------------------------------------------------

    def _ranked(self, query) -> list:
        """All ``(path, raw_score, entry)`` pairs, best first, score > 0."""
        if query is None or not str(query).strip():
            return []
        self._ensure_built()
        query_vector = embed(query, dim=self.dim)
        if not query_vector:
            return []
        scored = []
        for entry in self._entries:
            score = cosine(query_vector, entry["vector"])
            if score > 0.0:
                scored.append((entry["path"], score, entry))
        scored.sort(key=lambda item: (-item[1], item[0]))
        return scored

    def search(self, query, limit=10, min_score=0.0) -> list:
        """Rank indexed files by cosine similarity to *query*.

        Returns ``[{"path", "score", "preview"}]`` sorted by descending
        score (ties broken by path), score rounded to 4 decimal places.
        Only positive scores at or above *min_score* are returned, so
        the default ``min_score=0.0`` means "any positive score".
        """
        limit = _coerce_limit(limit, 10)
        if limit <= 0:
            return []
        try:
            threshold = float(min_score)
        except (TypeError, ValueError):
            threshold = 0.0
        results = []
        for path, score, entry in self._ranked(query):
            if score < threshold:
                continue
            results.append(
                {
                    "path": path,
                    "score": round(score, 4),
                    "preview": entry["preview"],
                }
            )
            if len(results) >= limit:
                break
        return results

    def search_abstain(self, query, limit=10) -> list:
        """Like :meth:`search`, but abstain (return ``[]``) when unsure.

        Abstains when there are no positive hits, when the top score
        is below 0.08 (:data:`ABSTAIN_MIN_SCORE`), or when the top two
        scores are within 0.02 of each other (:data:`ABSTAIN_AMBIGUITY_MARGIN`)
        while the top score is below 0.15 (:data:`ABSTAIN_AMBIGUITY_TOP`).
        Thresholds are applied to the rounded scores that
        :meth:`search` returns; at least two candidates are always
        considered for the margin, even when ``limit`` is 1.
        """
        limit = _coerce_limit(limit, 10)
        if limit <= 0:
            return []
        results = self.search(query, limit=max(limit, 2))
        if not results:
            return []
        top1 = results[0]["score"]
        top2 = results[1]["score"] if len(results) > 1 else 0.0
        if top1 < ABSTAIN_MIN_SCORE:
            return []
        if (
            top1 < ABSTAIN_AMBIGUITY_TOP
            and (top1 - top2) < ABSTAIN_AMBIGUITY_MARGIN
        ):
            return []
        return results[:limit]

    # -- hybrid fusion ------------------------------------------------------

    def _normalize_lexical_paths(self, lexical_hits) -> list:
        """Turn injected lexical hits into an ordered, de-duplicated path list.

        Accepts a single path, an iterable of paths / hit dicts (with a
        ``"path"`` or ``"file"`` key, as in ``harnessd.intel``) / objects
        with a ``path`` attribute, or a ``{path: score}`` mapping.
        Absolute paths under ``root`` are relativised.
        """
        if lexical_hits is None:
            return []
        if isinstance(lexical_hits, (str, os.PathLike)):
            items = [lexical_hits]
        elif isinstance(lexical_hits, dict):
            if "path" in lexical_hits or "file" in lexical_hits:
                items = [lexical_hits]
            else:
                items = list(lexical_hits.keys())
        else:
            items = list(lexical_hits)
        paths = []
        seen = set()
        for item in items:
            if item is None:
                continue
            if isinstance(item, dict):
                raw = item.get("path") or item.get("file") or ""
            elif isinstance(item, (list, tuple)) and item:
                raw = item[0]
            elif hasattr(item, "path"):
                raw = getattr(item, "path")
            elif hasattr(item, "__fspath__"):
                raw = os.fspath(item)
            else:
                raw = item
            path = str(raw).strip()
            if not path:
                continue
            if os.path.isabs(path):
                try:
                    path = Path(path).resolve().relative_to(
                        self.root.resolve()
                    ).as_posix()
                except (ValueError, OSError):
                    pass
            path = path.replace(os.sep, "/")
            while path.startswith("./"):
                path = path[2:]
            if path and path not in seen:
                seen.add(path)
                paths.append(path)
        return paths

    def hybrid(self, query, lexical_hits, limit=10) -> list:
        """Fuse semantic ranking with injected lexical hits via RRF.

        *lexical_hits* is a ranked list of paths (or intel-style hit
        dicts; see :meth:`_normalize_lexical_paths`).  The semantic
        ranking is truncated to *limit* entries, then both lists are
        fused with reciprocal-rank fusion (``1 / (60 + rank)`` per
        list, ranks starting at 1, as in ``harnessd.intel``).  Paths
        that appear only lexically are kept, with ``"lexical"`` as
        their only source.  Ties in the fused score are broken by the
        raw semantic score, then by path.

        Returns ``[{"path", "score", "sources"}]`` where ``score`` is
        the fused RRF score rounded to 6 decimal places and ``sources``
        is ``["semantic"]``, ``["lexical"]``, or both.
        """
        limit = _coerce_limit(limit, 10)
        if limit <= 0:
            return []
        lexical_paths = self._normalize_lexical_paths(lexical_hits)
        semantic_paths = []
        semantic_scores = {}
        for path, score, _entry in self._ranked(query)[:limit]:
            semantic_paths.append(path)
            semantic_scores[path] = score

        fused: dict = {}
        sources: dict = {}
        for rank, path in enumerate(semantic_paths, start=1):
            fused[path] = fused.get(path, 0.0) + 1.0 / (_RRF_K + rank)
            sources[path] = sources.get(path, set()) | {"semantic"}
        for rank, path in enumerate(lexical_paths, start=1):
            fused[path] = fused.get(path, 0.0) + 1.0 / (_RRF_K + rank)
            sources[path] = sources.get(path, set()) | {"lexical"}

        ordered = sorted(
            fused.items(),
            key=lambda item: (
                -item[1],
                -semantic_scores.get(item[0], -1.0),
                item[0],
            ),
        )
        return [
            {
                "path": path,
                "score": round(score, 6),
                "sources": [
                    name
                    for name in ("semantic", "lexical")
                    if name in sources[path]
                ],
            }
            for path, score in ordered[:limit]
        ]

    # -- persistence --------------------------------------------------------

    def save(self, path) -> None:
        """Write the index to *path* as JSON.

        Format: ``{"version": 1, "dim": ..., "root": ..., "files":
        {path: {"vector": {slot: weight}, "preview": ...}}}``.
        """
        self._ensure_built()
        data = {
            "version": INDEX_VERSION,
            "dim": self.dim,
            "root": str(self.root),
            "files": {
                entry["path"]: {
                    "vector": {
                        str(slot): round(float(value), 6)
                        for slot, value in sorted(entry["vector"].items())
                    },
                    "preview": entry["preview"],
                }
                for entry in self._entries
            },
        }
        target = Path(path)
        if target.parent and str(target.parent) not in ("", "."):
            target.parent.mkdir(parents=True, exist_ok=True)
        import tempfile as _tempfile
        _fd, _tmp = _tempfile.mkstemp(dir=str(target.parent or "."),
                                      prefix=f".{target.name}.", suffix=".tmp")
        try:
            with os.fdopen(_fd, "w", encoding="utf-8") as _f:
                _f.write(json.dumps(data, ensure_ascii=False, indent=2))
                _f.flush()
                os.fsync(_f.fileno())
            os.replace(_tmp, target)
        except BaseException:
            try:
                os.unlink(_tmp)
            except OSError:
                pass
            raise

    def load(self, path=None):
        """Load an index saved by :meth:`save`.

        Normally called on an instance -- ``index.load(path)`` loads
        into ``index`` (updating its ``dim``) and returns it.  It can
        also be called on the class -- ``SemanticIndex.load(path)`` --
        which creates a new index rooted at the saved root (or ``"."``)
        and returns it.  A missing ``version`` is treated as version 1;
        any other version than :data:`INDEX_VERSION` is rejected.
        Loaded vectors are re-normalised.
        """
        class_call = not isinstance(self, SemanticIndex)
        if class_call:
            # Class-level call ``SemanticIndex.load(path)``: ``self``
            # is actually the path argument.
            index = SemanticIndex(Path("."))
            file_path = self
        else:
            index = self
            file_path = path
        if file_path is None:
            raise TypeError("load() requires a path")
        data = json.loads(Path(file_path).read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("semantic index file must contain a JSON object")
        if "files" in data or "entries" in data:
            version = data.get("version", INDEX_VERSION)
            if version != INDEX_VERSION:
                raise ValueError(
                    "unsupported semantic index version: {!r}".format(version)
                )
            files_map = data.get("files") or data.get("entries") or {}
            dim = data.get("dim", index.dim)
            saved_root = data.get("root")
            if class_call and saved_root:
                index.root = Path(saved_root)
        elif "version" in data and isinstance(data["version"], dict):
            # A bare {path: {...}} mapping containing a file literally
            # named "version" -- treat the whole object as the mapping.
            files_map = data
            dim = index.dim
        else:
            # Bare {path: {"vector": ..., "preview": ...}} mapping.
            files_map = data
            dim = index.dim
        if not isinstance(files_map, dict):
            raise ValueError("semantic index files must be a JSON object")
        index.dim = _validate_dim(dim)
        entries = []
        for rel, raw in files_map.items():
            if not isinstance(raw, dict):
                continue
            vector = {}
            for slot, value in (raw.get("vector") or {}).items():
                try:
                    slot_int = int(slot)
                    weight = float(value)
                except (TypeError, ValueError):
                    continue
                if weight != 0.0 and 0 <= slot_int < index.dim:
                    vector[slot_int] = weight
            if vector:
                norm = math.sqrt(
                    sum(value * value for value in vector.values())
                )
                if norm > 0.0:
                    vector = {
                        slot: value / norm
                        for slot, value in sorted(vector.items())
                    }
            entries.append(
                {
                    "path": str(rel),
                    "vector": vector,
                    "preview": str(raw.get("preview") or ""),
                }
            )
        index._entries = entries
        index._built = True
        index._built_ms = 0
        return index


def hybrid(index, query=None, lexical_hits=None, limit=10, **kwargs) -> list:
    """Module-level convenience wrapper for :meth:`SemanticIndex.hybrid`.

    Canonical call: ``hybrid(index, query, lexical_hits, limit=10)``.
    The calling convention ``hybrid(query, lexical_hits, index=idx)``
    is also accepted.
    """
    if isinstance(index, SemanticIndex):
        return index.hybrid(query, lexical_hits, limit=limit)
    idx = kwargs.get("index") or kwargs.get("semantic_index")
    if isinstance(idx, SemanticIndex) and isinstance(index, str):
        hits = lexical_hits
        if hits is None and query is not None and not isinstance(query, str):
            hits = query
        return idx.hybrid(index, hits, limit=limit)
    raise TypeError(
        "hybrid() requires a SemanticIndex: hybrid(index, query, lexical_hits)"
    )
