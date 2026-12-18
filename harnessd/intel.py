"""Repository intelligence helpers for the harness kernel.

The functions in this module are intentionally dependency-free (stdlib only)
and deliberately approximate: they rely on file names, regular expressions,
indentation (Python) and brace scopes (JS/TS, Go and Rust) rather than full
parsers.  That makes them robust on incomplete or broken trees -- exactly
the situation a coding harness is usually investigating -- at the cost of
occasional false positives from strings or comments, which the call-graph
helpers mitigate by stripping comments/strings before scanning.

Call-graph scope model (approximate, documented):

* Python: indentation scopes.  ``def``/``async def``/``class`` lines push a
  named scope; the innermost enclosing ``def`` is the caller, qualified
  as ``Class.method`` when the def sits directly in a class body.
* JS/TS, Go, Rust: brace scopes.  A definition (``function``/arrow/class/
  method, ``func``, ``fn``) becomes active at its opening brace and stays
  active until the matching closing brace.  Anonymous blocks (``impl``,
  object literals, ``if`` bodies, ...) are transparent: calls inside them
  are attributed to the nearest enclosing named scope.  Class methods are
  qualified as ``Class.method`` (JS/TS) or ``Receiver.method`` (Go);
  Rust ``impl`` methods keep their bare name.  The pending-definition
  heuristic assumes the next ``{`` at the definition's parenthesis depth
  opens its body (so braces inside parameter lists do not count), and
  pending definitions are dropped at a ``;`` at that depth (headers end
  without a body, e.g. Rust trait signatures).

Definition lines never produce edges, and calls with no enclosing
function scope (module level, or a Python class body) are skipped.
Callees are stored as their final name segment (``self.helper()`` and
``obj.method()`` record ``helper``/``method``), matching symbol names;
:func:`callers_of`/:func:`callees_of` additionally accept qualified
query names by matching on the last segment.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path, PurePosixPath

__all__ = [
    "EXCLUDE_DIRS",
    "is_secret_path",
    "_iter_files",
    "repo_map",
    "hybrid_search",
    "context_pack",
    "symbol_graph",
    "symbol_search",
    "call_graph",
    "callers_of",
    "callees_of",
    "fingerprint_error",
    "flaky_scan",
    "affected_tests",
    "symbol_refs",
]

EXCLUDE_DIRS = {".git", "node_modules", "target", "__pycache__", "data", "cas", "archive"}

_JS_EXTENSIONS = {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}
_SOURCE_EXTENSIONS = {".py"} | _JS_EXTENSIONS | {".go", ".rs"}
_SYMBOL_EXTENSIONS = {".py"} | _JS_EXTENSIONS | {".go", ".rs"}
_CALL_EXTENSIONS = {".py"} | _JS_EXTENSIONS | {".go", ".rs"}

_MAX_SYMBOLS = 2000
_MAX_EDGES = 5000
_RRF_K = 60


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------


def _is_secret_basename(base: str) -> bool:
    if base == ".netrc":
        return True
    if base.startswith(".env"):
        return True
    if base.startswith("id_rsa"):
        return True
    if base.startswith("credentials"):
        return True
    if "secret" in base:
        return True
    if base.endswith(".pem") or base.endswith(".key"):
        return True
    return False


def is_secret_path(name) -> bool:
    """Return True if *name* looks like a secret/credential file.

    Matches (case-insensitively, on the basename): ``.env*``, ``*.pem``,
    ``*.key``, ``id_rsa*``, ``credentials*``, ``*secret*`` and ``.netrc``.
    """
    segments = [segment for segment in re.split(r"[\\/]+", str(name)) if segment]
    if not segments:
        return False
    return _is_secret_basename(segments[-1].lower())


def _read_text(path) -> str:
    try:
        return Path(path).read_bytes().decode("utf-8", errors="ignore")
    except OSError:
        return ""


def _iter_files(root):
    """Yield ``(full_path, rel_posix)`` for every file under *root*, sorted.

    ``full_path`` is a :class:`pathlib.Path`.  Excluded directories (see
    :data:`EXCLUDE_DIRS`) and secret files are skipped.  Results are
    sorted by the POSIX-style relative path.
    """
    root_path = Path(root) if root is not None else Path(".")
    collected = []
    if not root_path.is_dir():
        return
    for dirpath, dirnames, filenames in os.walk(root_path):
        dirnames[:] = sorted(d for d in dirnames if d not in EXCLUDE_DIRS)
        # Never descend through symlinked dirs (os.walk lists them in
        # dirnames; following them would let intel read outside root).
        dirnames[:] = [d for d in dirnames if not (Path(dirpath) / d).is_symlink()]
        for filename in sorted(filenames):
            if is_secret_path(filename):
                continue
            full = Path(dirpath) / filename
            if full.is_symlink():
                continue  # symlinked files are never read (secret read-through)
            try:
                rel = full.relative_to(root_path).as_posix()
            except ValueError:
                rel = os.path.relpath(full, root_path).replace(os.sep, "/")
            collected.append((full, rel))
    collected.sort(key=lambda item: item[1])
    yield from collected


def _extension(rel_posix: str) -> str:
    return PurePosixPath(rel_posix).suffix.lower()


def _source_files(root, extensions):
    return [
        (full, rel) for full, rel in _iter_files(root) if _extension(rel) in extensions
    ]


def _limit_max_files(max_files, default=300) -> int | None:
    if max_files is None:
        return None
    try:
        return max(0, int(max_files))
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# repo_map
# ---------------------------------------------------------------------------


def repo_map(root, max_files=400):
    """Return a lightweight map of the repository under *root*.

    ``{"root", "files": [{"path", "lines", "bytes"}], "truncated", "text"}``
    where ``text`` is a plain-text listing capped at 6000 characters.
    """
    root_path = Path(root) if root is not None else Path(".")
    all_files = list(_iter_files(root_path))
    limit = _limit_max_files(max_files, default=400)
    selected = all_files if limit is None else all_files[:limit]
    truncated = len(all_files) > len(selected)

    entries = []
    for full, rel in selected:
        try:
            size = os.path.getsize(full)
        except OSError:
            size = 0
        try:
            data = Path(full).read_bytes()
        except OSError:
            data = b""
        if not data:
            lines = 0
        else:
            lines = data.count(b"\n") + (0 if data.endswith(b"\n") else 1)
        entries.append({"path": rel, "lines": lines, "bytes": size})

    text_lines = [
        "{} ({} lines, {} bytes)".format(e["path"], e["lines"], e["bytes"])
        for e in entries
    ]
    if truncated:
        text_lines.append("... (truncated)")
    text = "\n".join(text_lines)[:6000]

    return {
        "root": str(root),
        "files": entries,
        "truncated": truncated,
        "text": text,
    }


# ---------------------------------------------------------------------------
# Search: hybrid (filename + content, RRF) and context packs
# ---------------------------------------------------------------------------


def _query_terms(query) -> list:
    if not query:
        return []
    return list(dict.fromkeys(re.findall(r"[a-z0-9_]+", str(query).lower())))


def _first_matching_line(text: str, terms, max_len: int = 160) -> str:
    for line in text.splitlines():
        lowered = line.lower()
        if any(term in lowered for term in terms):
            return line.strip()[:max_len]
    return ""


def hybrid_search(root, query, k=10):
    """Search *root* for *query*, fusing filename and content hits with RRF.

    Returns ``[{"path", "score", "snippet"}]`` sorted by descending score
    (ties broken by path).  ``snippet`` is the first matching line,
    stripped and truncated to 160 characters; it is empty for
    filename-only hits.  An empty query returns ``[]``.
    """
    if query is None or not str(query).strip():
        return []
    terms = _query_terms(query)
    if not terms:
        return []
    try:
        limit = int(k)
    except (TypeError, ValueError):
        limit = 10
    if limit <= 0:
        return []

    files = list(_iter_files(root))
    texts = {}

    def text_of(full, rel):
        if rel not in texts:
            texts[rel] = _read_text(full)
        return texts[rel]

    filename_hits = []
    content_hits = []
    for full, rel in files:
        rel_lower = rel.lower()
        name_matches = sum(rel_lower.count(term) for term in terms)
        if name_matches:
            filename_hits.append((-name_matches, rel))
        text_lower = text_of(full, rel).lower()
        occurrences = sum(text_lower.count(term) for term in terms)
        if occurrences:
            content_hits.append((-occurrences, rel))

    filename_hits.sort()
    content_hits.sort()

    scores = {}
    for rank, (_neg, rel) in enumerate(filename_hits, start=1):
        scores[rel] = scores.get(rel, 0.0) + 1.0 / (_RRF_K + rank)
    for rank, (_neg, rel) in enumerate(content_hits, start=1):
        scores[rel] = scores.get(rel, 0.0) + 1.0 / (_RRF_K + rank)

    by_rel = {rel: full for full, rel in files}
    results = []
    for rel, score in scores.items():
        results.append(
            {
                "path": rel,
                "score": score,
                "snippet": _first_matching_line(text_of(by_rel[rel], rel), terms),
            }
        )
    results.sort(key=lambda item: (-item["score"], item["path"]))
    return results[:limit]


def context_pack(root, goal, max_chars=8000):
    """Build a goal-directed context pack, or abstain if there is
    nothing usable (no terms of length >= 4, or no hits).

    Terms are the unique words of length >= 4 in *goal*; candidate
    files come from :func:`hybrid_search` over those terms (top 10).
    ``files`` holds ``{"path", "snippet"}`` entries and ``text``
    concatenates their blocks within *max_chars*.
    """
    try:
        budget = int(max_chars)
    except (TypeError, ValueError):
        budget = 8000

    terms = [term for term in _query_terms(goal) if len(term) >= 4]
    # _query_terms already dedups, preserving order.
    if not terms:
        return {
            "abstain": True,
            "reason": "no usable terms in goal",
            "files": [],
            "text": "",
        }

    hits = hybrid_search(root, " ".join(terms), k=10)
    if not hits:
        return {
            "abstain": True,
            "reason": "no matching files found",
            "files": [],
            "text": "",
        }

    if budget <= 0:
        return {
            "abstain": True,
            "reason": "max_chars too small",
            "files": [],
            "text": "",
        }

    files_out = []
    blocks = []
    total = 0
    sep = "\n\n"
    for hit in hits:
        path = hit["path"]
        snippet = (hit.get("snippet") or "")[:160]
        block = f"{path}\n{snippet}" if snippet else path
        extra = len(block) + (len(sep) if blocks else 0)
        if total + extra <= budget:
            blocks.append(block)
            files_out.append({"path": path, "snippet": snippet})
            total += extra
            continue
        # Doesn't fully fit: truncate the snippet to fill the budget.
        remaining = budget - total - (len(sep) if blocks else 0)
        if remaining <= 0 or remaining < len(path):
            break
        avail = remaining - len(path) - 1  # room after "path\n"
        truncated = snippet[:avail] if avail > 0 else ""
        block = f"{path}\n{truncated}" if truncated else path
        blocks.append(block)
        files_out.append({"path": path, "snippet": truncated})
        total += len(block) + (len(sep) if len(blocks) > 1 else 0)
        break

    if not files_out:
        return {
            "abstain": True,
            "reason": "max_chars too small to include any file",
            "files": [],
            "text": "",
        }

    text = sep.join(blocks)[:budget]
    return {"abstain": False, "reason": "", "files": files_out, "text": text}


# ---------------------------------------------------------------------------
# Symbol graph / search
# ---------------------------------------------------------------------------

_PY_DEF_RE = re.compile(r"^\s*(?:async\s+def|def)\s+([A-Za-z_]\w*)\s*\(")
_PY_CLASS_RE = re.compile(r"^\s*class\s+([A-Za-z_]\w*)\b")
_JS_FUNC_RE = re.compile(r"\bfunction\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*\(")
_JS_ARROW_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*=\s*"
    r"(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*=>"
)
_JS_VAR_FUNC_RE = re.compile(
    r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?:<[^>]*>)?\s*=\s*"
    r"(?:async\s*)?function\s*\*?\s*(?:[A-Za-z_$][\w$]*)?\s*(?:<[^>]*>)?\s*\("
)
_JS_CLASS_RE = re.compile(r"\bclass\s+([A-Za-z_$][\w$]*)\b")
_GO_FUNC_RE = re.compile(
    r"\bfunc\s+(?:\((?P<recv>[^)]*)\)\s*)?(?P<name>[A-Za-z_]\w*)\s*"
    r"(?:\[[^\]]*\])?\s*\("
)
_RS_FN_RE = re.compile(r"\bfn\s+([A-Za-z_]\w*)\s*(?:\(|<)")
_RS_STRUCT_RE = re.compile(r"\bstruct\s+([A-Za-z_]\w*)\b")


def _symbols_in_text(rel: str, text: str) -> list:
    ext = _extension(rel)
    found = []  # (line, position, name, kind)
    seen = set()

    def add(line_no, pos, name, kind):
        key = (line_no, name)
        if key in seen:
            return
        seen.add(key)
        found.append((line_no, pos, name, kind))

    for line_no, line in enumerate(text.splitlines(), start=1):
        if ext == ".py":
            match = _PY_DEF_RE.match(line)
            if match:
                add(line_no, match.start(1), match.group(1), "function")
                continue
            match = _PY_CLASS_RE.match(line)
            if match:
                add(line_no, match.start(1), match.group(1), "class")
        elif ext in _JS_EXTENSIONS:
            for match in _JS_FUNC_RE.finditer(line):
                add(line_no, match.start(1), match.group(1), "function")
            for match in _JS_ARROW_RE.finditer(line):
                add(line_no, match.start(1), match.group(1), "function")
            for match in _JS_VAR_FUNC_RE.finditer(line):
                add(line_no, match.start(1), match.group(1), "function")
            for match in _JS_CLASS_RE.finditer(line):
                add(line_no, match.start(1), match.group(1), "class")
        elif ext == ".go":
            match = _GO_FUNC_RE.search(line)
            if match:
                # Receiver methods are reported as plain functions.
                add(line_no, match.start("name"), match.group("name"), "function")
        elif ext == ".rs":
            for match in _RS_FN_RE.finditer(line):
                add(line_no, match.start(1), match.group(1), "function")
            for match in _RS_STRUCT_RE.finditer(line):
                add(line_no, match.start(1), match.group(1), "struct")

    found.sort(key=lambda item: (item[0], item[1]))
    return [
        {"name": name, "kind": kind, "file": rel, "line": line_no}
        for line_no, _pos, name, kind in found
    ]


def symbol_graph(root, max_files=300):
    """Extract symbol definitions from source files under *root*.

    Covers Python (``def``/``async def``/``class``), JS/TS
    (``function``, const-arrow functions, ``class``), Go (``func`` and
    receiver methods) and Rust (``fn``, ``struct``).  Files over
    512KiB are skipped.  At most 2000 symbols are returned;
    ``truncated`` is True when the file-count or symbol cap cut the
    results short.
    """
    files = _source_files(root, _SYMBOL_EXTENSIONS)
    limit = _limit_max_files(max_files, default=300)
    selected = files if limit is None else files[:limit]
    truncated = len(files) > len(selected)

    symbols = []
    stop = False
    for full, rel in selected:
        try:
            if os.path.getsize(full) > 512 * 1024:
                continue
        except OSError:
            continue
        for symbol in _symbols_in_text(rel, _read_text(full)):
            if len(symbols) >= _MAX_SYMBOLS:
                truncated = True
                stop = True
                break
            symbols.append(symbol)
        if stop:
            break
    return {"symbols": symbols[:_MAX_SYMBOLS], "truncated": truncated}


def symbol_search(root, query, k=10):
    """Rank symbols matching *query* (case-insensitive substring).

    Exact matches rank first, then prefix (startswith) matches, then
    other substring matches.  Returns symbol dicts like those from
    :func:`symbol_graph`, limited to *k* entries.
    """
    needle = str(query or "").strip().lower()
    if not needle:
        return []
    try:
        limit = int(k)
    except (TypeError, ValueError):
        limit = 10
    if limit <= 0:
        return []

    def tier(name_lower: str):
        if name_lower == needle:
            return 0
        if name_lower.startswith(needle):
            return 1
        if needle in name_lower:
            return 2
        return None

    ranked = []
    for index, symbol in enumerate(symbol_graph(root)["symbols"]):
        symbol_tier = tier(symbol["name"].lower())
        if symbol_tier is not None:
            # Original graph order is preserved within a tier.
            ranked.append((symbol_tier, index, symbol))
    ranked.sort(key=lambda item: (item[0], item[1]))
    return [item[2] for item in ranked[:limit]]


# ---------------------------------------------------------------------------
# Strippers used by the call-graph scanners
# ---------------------------------------------------------------------------


def _blank_range(chars, text, start, end):
    for index in range(start, min(end, len(text))):
        if chars[index] != "\n":
            chars[index] = " "


def _strip_python_code(text: str) -> str:
    """Blank out Python strings and comments, preserving layout."""
    chars = list(text)
    index = 0
    length = len(text)
    while index < length:
        char = text[index]
        if char == "#":
            end = index
            while end < length and text[end] != "\n":
                end += 1
            _blank_range(chars, text, index, end)
            index = end
        elif char in ("'", '"'):
            if text.startswith(char * 3, index):
                quote = char * 3
                end = text.find(quote, index + 3)
                stop = length if end == -1 else end + 3
            else:
                stop = index + 1
                while stop < length and text[stop] not in (char, "\n"):
                    if text[stop] == "\\":
                        stop += 1
                    stop += 1
                if stop < length and text[stop] == char:
                    stop += 1
            _blank_range(chars, text, index, stop)
            index = stop
        else:
            index += 1
    return "".join(chars)


_RS_RAW_STRING_RE = re.compile(r'r(#*)"')
_RS_CHAR_RE = re.compile(r"'(?:\\.|[^'\\\n])'")


def _strip_c_like_code(text: str, ext: str) -> str:
    """Blank out comments and strings in JS/TS, Go or Rust code."""
    chars = list(text)
    index = 0
    length = len(text)
    if ext == ".rs":
        quote_chars = {'"'}
    else:
        quote_chars = {'"', "'", "`"}

    while index < length:
        char = text[index]
        if text.startswith("//", index):
            end = text.find("\n", index)
            stop = length if end == -1 else end
            _blank_range(chars, text, index, stop)
            index = stop
            continue
        if text.startswith("/*", index):
            end = text.find("*/", index + 2)
            stop = length if end == -1 else end + 2
            _blank_range(chars, text, index, stop)
            index = stop
            continue
        if ext == ".rs" and char == "r" and (index == 0 or not (text[index - 1].isalnum() or text[index - 1] == "_")):
            match = _RS_RAW_STRING_RE.match(text, index)
            if match:
                terminator = '"' + match.group(1)
                end = text.find(terminator, match.end())
                stop = length if end == -1 else end + len(terminator)
                _blank_range(chars, text, index, stop)
                index = stop
                continue
        if ext == ".rs" and char == "'":
            match = _RS_CHAR_RE.match(text, index)
            if match:
                _blank_range(chars, text, index, match.end())
                index = match.end()
                continue
            index += 1  # lifetime such as 'a -- leave it alone
            continue
        if char in quote_chars:
            raw = ext == ".go" and char == "`"
            stop = index + 1
            while stop < length:
                current = text[stop]
                if current == char:
                    stop += 1
                    break
                if current == "\n" and char != "`":
                    break
                if current == "\\" and not raw:
                    stop += 1
                stop += 1
            _blank_range(chars, text, index, stop)
            index = stop
            continue
        index += 1
    return "".join(chars)


# ---------------------------------------------------------------------------
# Call graph
# ---------------------------------------------------------------------------

_PY_CALL_RE = re.compile(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(")
_PY_DEF_LINE_RE = re.compile(r"(?:async\s+def|def)\s+([A-Za-z_]\w*)\s*\(")
_PY_CLASS_LINE_RE = re.compile(r"class\s+([A-Za-z_]\w*)\b")
_PY_KEYWORDS = {
    "if", "for", "while", "return", "print", "len", "str", "int",
    "list", "dict", "set", "range", "isinstance", "enumerate", "zip",
    "min", "max", "sum", "abs",
}


def _python_call_edges(rel: str, text: str) -> list:
    edges = []
    stack = []  # (indent, kind, qualified, bare); kind is "def" or "class"
    for line_no, line in enumerate(_strip_python_code(text).splitlines(), start=1):
        if not line.strip():
            continue
        prefix = line[: len(line) - len(line.lstrip())]
        indent = len(prefix.expandtabs(8))
        stripped = line.strip()

        def_match = _PY_DEF_LINE_RE.match(stripped)
        class_match = None if def_match else _PY_CLASS_LINE_RE.match(stripped)
        while stack and indent <= stack[-1][0]:
            stack.pop()

        if def_match or class_match:
            kind = "class" if class_match else "def"
            name = (class_match or def_match).group(1)
            if stack and stack[-1][1] == "class":
                qualified = "{}.{}".format(stack[-1][2], name)
            else:
                qualified = name
            stack.append((indent, kind, qualified, name))
            continue

        caller = None
        for _ind, kind, qualified, _bare in reversed(stack):
            if kind == "def":
                caller = qualified
                break
        if caller is None:
            # Module-level and class-body calls have no enclosing def.
            continue

        for match in _PY_CALL_RE.finditer(line):
            callee = match.group(1).split(".")[-1]
            if callee in _PY_KEYWORDS:
                continue
            edges.append(
                {"caller": caller, "callee": callee, "file": rel, "line": line_no}
            )
    return edges


_JS_CALL_RE = re.compile(r"([A-Za-z_$][\w$]*(?:(?:\?\.|\.)[A-Za-z_$][\w$]*)*)\s*\(")
_GO_CALL_RE = re.compile(r"([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\s*\(")
_RS_CALL_RE = re.compile(r"([A-Za-z_]\w*(?:(?:::|\.)[A-Za-z_]\w*)*)\s*!?\s*\(")
_JS_METHOD_RE = re.compile(
    r"(?:^|[{;}]|\n)[ \t]*"
    r"(?:(?:async|static|get|set|public|private|protected|readonly|abstract)\s+)*"
    r"([A-Za-z_$][\w$]*)\s*(?:<[^>\n]*>)?\s*\([^)\n]*\)\s*"
    r"(?:\s*:\s*[^{;\n]*?)?\s*\{"
)
_GO_VAR_FUNC_RE = re.compile(r"\b([A-Za-z_]\w*)\s*:=\s*func\s*\(")

_JS_KEYWORDS = {
    "if", "for", "while", "switch", "catch", "return", "new",
    "function", "console", "setTimeout", "setInterval", "require",
}
_JS_METHOD_KEYWORDS = _JS_KEYWORDS | {
    "else", "do", "typeof", "instanceof", "in", "of", "yield", "await",
    "delete", "void", "throw",
}
_GO_KEYWORDS = {"if", "for", "switch", "select", "return", "func"}
_RS_KEYWORDS = {"if", "for", "while", "match", "return"}


def _js_defs(line: str, in_class: bool = False):
    defs = []
    for match in _JS_FUNC_RE.finditer(line):
        defs.append((match.start(1), match.group(1), "function"))
    for match in _JS_ARROW_RE.finditer(line):
        defs.append((match.start(1), match.group(1), "arrow"))
    for match in _JS_VAR_FUNC_RE.finditer(line):
        defs.append((match.start(1), match.group(1), "function"))
    for match in _JS_CLASS_RE.finditer(line):
        defs.append((match.start(1), match.group(1), "class"))
    if in_class:
        for match in _JS_METHOD_RE.finditer(line):
            if match.group(1) not in _JS_METHOD_KEYWORDS:
                defs.append((match.start(1), match.group(1), "function"))
    defs.sort(key=lambda item: item[0])
    # Drop duplicate names on the same line (e.g. var + function expr).
    unique = []
    seen_names = set()
    for item in defs:
        if item[1] in seen_names:
            continue
        seen_names.add(item[1])
        unique.append(item)
    return unique


def _go_qualified_name(recv, name):
    """``RecvType.Name`` best effort from a Go receiver clause, else name."""
    if recv:
        cleaned = re.sub(r"\[.*?\]", "", recv)
        words = re.findall(r"[A-Za-z_]\w*", cleaned)
        if words:
            recv_type = words[-1] if len(words) >= 2 else words[0]
            if recv_type:
                return "{}.{}".format(recv_type, name)
    return name


def _go_defs(line: str):
    defs = []
    for match in _GO_FUNC_RE.finditer(line):
        qualified = _go_qualified_name(match.group("recv"), match.group("name"))
        defs.append((match.start("name"), qualified, "function"))
    for match in _GO_VAR_FUNC_RE.finditer(line):
        defs.append((match.start(1), match.group(1), "function"))
    defs.sort(key=lambda item: item[0])
    return defs


def _rust_defs(line: str):
    return [
        (match.start(1), match.group(1), "function")
        for match in _RS_FN_RE.finditer(line)
    ]


def _brace_scope_edges(rel: str, text: str, ext: str) -> list:
    """Approximate call edges for JS/TS, Go and Rust via brace scopes."""
    if ext in _JS_EXTENSIONS:
        def_finder, call_re, keywords = _js_defs, _JS_CALL_RE, _JS_KEYWORDS
        allow_arrow = True
    elif ext == ".go":
        def_finder, call_re, keywords = _go_defs, _GO_CALL_RE, _GO_KEYWORDS
        allow_arrow = False
    else:  # Rust
        def_finder, call_re, keywords = _rust_defs, _RS_CALL_RE, _RS_KEYWORDS
        allow_arrow = False

    edges = []
    stack = []  # (qualified name or None, body depth, kind)
    pending = []  # (name, kind, paren depth at def) awaiting their opening brace
    depth = 0
    paren_depth = 0

    def innermost_named():
        return next((f for f in reversed(stack) if f[0] is not None), None)

    for line_no, line in enumerate(_strip_c_like_code(text, ext).splitlines(), start=1):
        if ext in _JS_EXTENSIONS:
            named = innermost_named()
            defs = _js_defs(line, in_class=bool(named and named[2] == "class"))
        else:
            defs = def_finder(line)
        def_starts = {pos for pos, _name, _kind in defs}
        events = []
        for pos, name, kind in defs:
            events.append((pos, 0, "def", (name, kind)))
        if allow_arrow:
            for match in re.finditer(r"=>", line):
                events.append((match.start(), 1, "arrow", None))
        for match in re.finditer(r"\{", line):
            events.append((match.start(), 2, "open", None))
        for match in re.finditer(r"\}", line):
            events.append((match.start(), 3, "close", None))
        for match in re.finditer(r";", line):
            events.append((match.start(), 5, "semi", None))
        for match in re.finditer(r"\(", line):
            events.append((match.start(), 6, "paren_open", None))
        for match in re.finditer(r"\)", line):
            events.append((match.start(), 6, "paren_close", None))
        for match in call_re.finditer(line):
            if match.start(1) in def_starts:
                continue
            callee = re.split(r"::|\?\.|\.", match.group(1))[-1]
            if callee in keywords:
                continue
            events.append((match.start(1), 4, "call", callee))
        events.sort(key=lambda item: (item[0], item[1]))

        for pos, _prio, event_type, payload in events:
            if event_type == "def":
                pending.append((payload[0], payload[1], paren_depth))
            elif event_type == "arrow":
                arrow_index = None
                for idx in range(len(pending) - 1, -1, -1):
                    if pending[idx][1] == "arrow":
                        arrow_index = idx
                        break
                if arrow_index is not None:
                    following = line[pos + 2 :].lstrip()
                    if not following.startswith("{"):
                        # Expression-body arrow: no brace scope opens.
                        # (Calls on this def line are suppressed below.)
                        pending.pop(arrow_index)
            elif event_type == "open":
                depth += 1
                # Only a "{" at the paren depth where the definition
                # started can be its body; "{"s inside the parameter
                # list (default objects, struct params, ...) are not.
                candidate = next(
                    (
                        idx
                        for idx, item in enumerate(pending)
                        if item[2] == paren_depth
                    ),
                    None,
                )
                if candidate is not None:
                    bare, kind, _pd = pending.pop(candidate)
                    named = innermost_named()
                    if named is not None and named[2] == "class":
                        qualified = "{}.{}".format(named[0], bare)
                    else:
                        qualified = bare
                    frame_kind = "class" if kind == "class" else "function"
                    stack.append((qualified, depth, frame_kind))
                else:
                    stack.append((None, depth, "block"))
            elif event_type == "close":
                depth = max(0, depth - 1)
                while stack and stack[-1][1] > depth:
                    stack.pop()
            elif event_type == "paren_open":
                paren_depth += 1
            elif event_type == "paren_close":
                paren_depth = max(0, paren_depth - 1)
            elif event_type == "semi":
                # A ";" at the definition's paren depth, before any "{",
                # ends a bodiless declaration (e.g. a Rust trait
                # signature): forget those defs.  Semicolons inside a
                # nested body (deeper paren depth) must not discard an
                # outer pending definition.
                pending = [item for item in pending if item[2] != paren_depth]
            elif event_type == "call":
                if defs:
                    # Def lines never produce edges (mirrors Python).
                    continue
                named = innermost_named()
                if named is None:
                    # Top-level calls have no enclosing function scope.
                    continue
                edges.append(
                    {
                        "caller": named[0],
                        "callee": payload,
                        "file": rel,
                        "line": line_no,
                    }
                )
    return edges


def call_graph(root, max_files=300):
    """Build an approximate call graph for source files under *root*.

    Returns ``{"edges": [{"caller", "callee", "file", "line"}], 
    "truncated": bool}`` capped at 5000 edges.  See the module docstring
    for the scope model used per language.
    """
    files = _source_files(root, _CALL_EXTENSIONS)
    limit = _limit_max_files(max_files, default=300)
    selected = files if limit is None else files[:limit]
    truncated = len(files) > len(selected)

    edges = []
    stop = False
    for full, rel in selected:
        ext = _extension(rel)
        text = _read_text(full)
        file_edges = (
            _python_call_edges(rel, text)
            if ext == ".py"
            else _brace_scope_edges(rel, text, ext)
        )
        for edge in file_edges:
            if len(edges) >= _MAX_EDGES:
                truncated = True
                stop = True
                break
            edges.append(edge)
        if stop:
            break
    return {"edges": edges[:_MAX_EDGES], "truncated": truncated}


def _last_segment(name) -> str:
    parts = re.split(r"::|\?\.|\.", str(name))
    return parts[-1] if parts else str(name)


def callers_of(root, name, max_files=300):
    """Sorted unique callers of *name* (matched on its last segment)."""
    if not name:
        return []
    target = _last_segment(str(name).strip())
    if not target:
        return []
    return sorted(
        {
            edge["caller"]
            for edge in call_graph(root, max_files=max_files)["edges"]
            if _last_segment(edge["callee"]) == target
        }
    )


def callees_of(root, name, max_files=300):
    """Sorted unique callees of *name* (matched on its last segment)."""
    if not name:
        return []
    target = _last_segment(str(name).strip())
    if not target:
        return []
    return sorted(
        {
            edge["callee"]
            for edge in call_graph(root, max_files=max_files)["edges"]
            if _last_segment(edge["caller"]) == target
        }
    )


# ---------------------------------------------------------------------------
# Error fingerprinting
# ---------------------------------------------------------------------------

_CATEGORY_PATTERNS = [
    (
        "syntax",
        [
            r"syntaxerror",
            r"syntax error",
            r"invalid syntax",
            r"unexpected token",
            r"unexpected indent",
            r"indentationerror",
            r"expected an indented block",
            r"unterminated (?:string|literal)",
            r"parseerror",
            r"parsing error",
            r"expected ['\"].{0,20}?['\"]",
        ],
    ),
    (
        "import",
        [
            r"modulenotfound",
            r"importerror",
            r"no module named",
            r"cannot find module",
            r"module not found",
            r"failed to import",
            r"unable to import",
            r"import error",
        ],
    ),
    (
        "test",
        [
            r"assertionerror",
            r"\bassert(?:ed|ion|s)?\b",
            r"\bpytest\b",
            r"\bunittest\b",
            r"\btest\w*\b[^\n]{0,40}\bfailed\b",
            r"\bfailed\b[^\n]{0,40}\btest\w*\b",
            r"\bfailed\s+\S*test",
            r"\b\d+\s+failed\b",
            r"\btest failures?\b",
        ],
    ),
    (
        "network",
        [
            r"connection",
            r"connection refused",
            r"connection reset",
            r"connection (?:failed|error|timed out)",
            r"\btimeout\b",
            r"\btimed out\b",
            r"\bnetwork\b",
            r"\bdns\b",
            r"name resolution",
            r"getaddrinfo",
            r"name or service not known",
            r"\bsocket\b",
            r"econnrefused",
            r"econnreset",
            r"enotfound",
            r"urlopen error",
            r"remote disconnected",
            r"http(?: error)?\s*(?:4\d\d|5\d\d)",
            r"bad gateway",
        ],
    ),
    (
        "type",
        [
            r"typeerror",
            r"attributeerror",
            r"has no attribute",
            r"object has no attribute",
            r"is not callable",
            r"not callable",
            r"unsupported operand",
            r"cannot read (?:properties|property)",
            r"undefined is not",
            r"unexpected keyword argument",
            r"got an unexpected keyword",
            r"is not subscriptable",
            r"is not iterable",
            r"not iterable",
            r"unhashable type",
            r"required .*argument",
            r"takes \d+ positional argument",
        ],
    ),
]
_COMPILED_CATEGORIES = [
    (category, [re.compile(pattern) for pattern in patterns])
    for category, patterns in _CATEGORY_PATTERNS
]


def _categorize(lower_text: str) -> str:
    for category, patterns in _COMPILED_CATEGORIES:
        if any(pattern.search(lower_text) for pattern in patterns):
            return category
    return "other"


def _normalize_error_text(text) -> str:
    lines = str(text or "").splitlines()[:6]
    normalized = "\n".join(lines).lower()
    # UUIDs and timestamps first, so their digits are not normalised piecemeal.
    normalized = re.sub(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        "<id>",
        normalized,
    )
    normalized = re.sub(
        r"\d{4}-\d{2}-\d{2}(?:[t ]\d{2}:\d{2}:\d{2}(?:\.\d+)?"
        r"(?:z|[+-]\d{2}:?\d{2})?)?",
        "<ts>",
        normalized,
    )
    normalized = re.sub(r"\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b", "<ts>", normalized)
    normalized = re.sub(r"\b\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?\b", "<ts>", normalized)
    # URLs and quoted content.
    normalized = re.sub(r"\b[a-z][a-z0-9+.\-]*://\S+", "<path>", normalized)
    normalized = re.sub(r'"[^"\n]*"|\'[^\'\n]*\'|`[^`\n]*`', "<str>", normalized)
    # Hex literals and paths (Windows, absolute Unix, relative, bare files).
    normalized = re.sub(r"\b0x[0-9a-f]+\b", "<hex>", normalized)
    normalized = re.sub(r"\b[a-z]:[\\/][^\s\"']+", "<path>", normalized)
    normalized = re.sub(r"(?<![\w~])(?:~)?(?:[\\/][\w.\-]+)+[\\/]?", "<path>", normalized)
    normalized = re.sub(r"\b[\w.\-]+(?:/[\w.\-]+)+\b", "<path>", normalized)
    normalized = re.sub(r"\b[\w.\-]+\.[a-z]{1,12}:\d+\b", "<path>", normalized)
    normalized = re.sub(r"\b[\w\-]+\.[a-z]{1,12}\b", "<path>", normalized)
    # Standalone hex runs, numbers, and finally long opaque tokens.
    normalized = re.sub(r"\b[0-9a-f]{8,}\b", "<hex>", normalized)
    normalized = re.sub(r"\b\d[\d,]*(?:\.\d+)?\b", "<num>", normalized)
    normalized = re.sub(r"\b[a-z0-9_\-]{16,}\b", "<long>", normalized)
    return re.sub(r"\s+", " ", normalized).strip()


def fingerprint_error(text):
    """Fingerprint an error message and classify it.

    Normalisation (over the first 6 lines) replaces timestamps, UUIDs,
    URLs, quoted strings, hex literals/runs, paths, numbers and long
    (>= 16 char) tokens with placeholders, then hashes the result with
    SHA-256 (first 16 hex chars).  Categories are checked in the order
    syntax > import > test > network > type > other.
    """
    if text is None:
        raw = ""
    elif isinstance(text, (bytes, bytearray)):
        raw = bytes(text).decode("utf-8", errors="replace")
    else:
        raw = str(text)
    normalized = _normalize_error_text(raw)
    fingerprint = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:16]
    return {"fingerprint": fingerprint, "category": _categorize(raw.lower())}


# ---------------------------------------------------------------------------
# Flaky-test scanning
# ---------------------------------------------------------------------------

_FLAKY_MARKERS = (
    "pytest.mark.skip",
    "pytest.mark.xfail",
    "@unittest.skip",
    "unittest.skip",
    "@flaky",
    "flaky(",
    "TODO FLAKY",
    "quarantine",
)
_MAX_FLAKY = 500
_FLAKY_CONTEXT_CAP = 120


def _is_test_path(rel_posix: str) -> bool:
    """A file is test-looking when its relative path contains ``test``
    (covering ``test_*.py``, ``*_test.go``, ``tests/`` directories and
    similar), when it is a ``*.spec.*`` file, or a pytest ``conftest``.
    """
    lowered = rel_posix.lower()
    if "test" in lowered:
        return True
    base = PurePosixPath(rel_posix).name.lower()
    if base == "conftest.py" or ".spec." in base:
        return True
    return False


def flaky_scan(root):
    """Find flaky/quarantine markers in test-looking files under *root*.

    One entry per matching line (the first marker, in list order, that
    appears on the line; matching is case-insensitive substring and the
    canonical marker string is reported).  Returns
    ``{"quarantined": [{"file", "line", "marker", "context"}], "count"}``
    with ``context`` the stripped line truncated to 120 chars, capped
    at 500 entries.
    """
    quarantined = []
    lowered_markers = tuple(marker.lower() for marker in _FLAKY_MARKERS)
    for full, rel in _iter_files(root):
        if len(quarantined) >= _MAX_FLAKY:
            break
        if not _is_test_path(rel):
            continue
        for line_no, line in enumerate(_read_text(full).splitlines(), start=1):
            if len(quarantined) >= _MAX_FLAKY:
                break
            low_line = line.lower()
            marker = None
            for canonical, lowered in zip(_FLAKY_MARKERS, lowered_markers):
                if lowered in low_line:
                    marker = canonical
                    break
            if marker is None:
                continue
            quarantined.append(
                {
                    "file": rel,
                    "line": line_no,
                    "marker": marker,
                    "context": line.strip()[:_FLAKY_CONTEXT_CAP],
                }
            )
    return {"quarantined": quarantined, "count": len(quarantined)}


# ---------------------------------------------------------------------------
# Affected-test heuristics
# ---------------------------------------------------------------------------


def _changed_rel(changed, root_path: Path) -> str:
    changed_str = str(changed)
    path = Path(changed_str)
    rel = None
    if path.is_absolute():
        try:
            rel = path.relative_to(root_path).as_posix()
        except ValueError:
            try:
                rel = path.resolve().relative_to(root_path.resolve()).as_posix()
            except ValueError:
                rel = path.name
    else:
        rel = changed_str.replace(os.sep, "/")
    while rel.startswith("./"):
        rel = rel[2:]
    return rel


def _core_stem(rel_posix: str) -> str:
    """Stem with test affixes stripped, lowercased.

    ``test_auth.py`` -> ``auth``, ``auth_test.py`` -> ``auth``,
    ``auth_test_extra.py`` -> ``auth``, ``auth.py`` -> ``auth``.
    """
    stem = PurePosixPath(rel_posix).stem.lower()
    core = stem
    if core.startswith("test_"):
        core = core[len("test_"):]
    elif "_test_" in core:
        core = core.split("_test_", 1)[0]
    elif core.endswith("_test"):
        core = core[: -len("_test")]
    return core


def _parent_posix(rel_posix: str) -> str:
    parent = PurePosixPath(rel_posix).parent.as_posix()
    return "" if parent == "." else parent


def affected_tests(changed_paths, root):
    """Map each changed path to existing candidate test paths.

    Heuristics (stem-aware, existing files only): candidates named
    ``test_<stem>.*`` / ``test_<stem>_*`` / ``<stem>_test.*`` /
    ``<stem>_test_*`` (plus JS/TS ``<stem>.test.*`` / ``<stem>.spec.*``)
    that live in the same directory as the changed file, in a root
    ``tests/`` directory, or anywhere shallow (depth <= 3).  The
    changed file itself is never included.  Keys are the changed
    paths exactly as supplied; values are sorted relative paths.
    """
    root_path = Path(root) if root is not None else Path(".")
    if isinstance(changed_paths, (str, os.PathLike)):
        changed_list = [changed_paths]
    else:
        changed_list = list(changed_paths or [])

    existing = [rel for _full, rel in _iter_files(root_path)]

    result = {}
    for changed in changed_list:
        rel_posix = _changed_rel(changed, root_path)
        changed_dir = _parent_posix(rel_posix)
        core = _core_stem(rel_posix)

        candidates = set()
        if core:
            prefixes = (
                "test_{}.".format(core),
                "test_{}_".format(core),
                "{}_test.".format(core),
                "{}_test_".format(core),
            )
            exact_stems = {"test_{}".format(core), "{}_test".format(core)}
            js_prefixes = ("{}.test.".format(core), "{}.spec.".format(core))
            js_exact_stems = {"{}.test".format(core), "{}.spec".format(core)}
            for cand in existing:
                if cand == rel_posix:
                    continue
                cand_dir = _parent_posix(cand)
                is_same_dir = cand_dir == changed_dir
                is_root_tests = cand_dir == "tests"
                is_shallow = len(PurePosixPath(cand).parts) <= 3
                if not (is_same_dir or is_root_tests or is_shallow):
                    continue
                base = PurePosixPath(cand).name.lower()
                stem = PurePosixPath(base).stem
                if (
                    base.startswith(prefixes)
                    or stem in exact_stems
                    or base.startswith(js_prefixes)
                    or stem in js_exact_stems
                ):
                    candidates.add(cand)
        result[changed] = sorted(candidates)
    return result


# ---------------------------------------------------------------------------
# Symbol references
# ---------------------------------------------------------------------------


def symbol_refs(root, name, max_files=300):
    """Count word-boundary mentions of *name* over source files.

    Qualified names (``obj.method``, ``mod::func``) are matched on their
    last segment, which is also the reported ``symbol``.  Returns
    ``{"symbol", "refs", "files"}`` where ``files`` lists the relative
    paths containing at least one mention.
    """
    symbol = str(name or "")
    identifier = _last_segment(symbol).strip()
    if not identifier or not re.fullmatch(r"[A-Za-z_$][\w$]*", identifier):
        return {"symbol": identifier, "refs": 0, "files": []}

    files = _source_files(root, _SOURCE_EXTENSIONS)
    limit = _limit_max_files(max_files, default=300)
    selected = files if limit is None else files[:limit]

    pattern = re.compile(
        r"(?<![A-Za-z0-9_$])" + re.escape(identifier) + r"(?![A-Za-z0-9_$])"
    )
    total = 0
    matched_files = []
    for full, rel in selected:
        count = len(pattern.findall(_read_text(full)))
        if count:
            total += count
            matched_files.append(rel)
    return {"symbol": identifier, "refs": total, "files": matched_files}
