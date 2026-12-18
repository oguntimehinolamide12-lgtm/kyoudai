"""Prompt-embedded tool protocol for chat-only models — Markdown-first.

Contract: the model replies with exactly ONE markdown action block:

    ```md
    tool: write
    path: src/a.py
    ---
    <file content verbatim>
    ```

Header lines are `key: value`; lines indented by two spaces continue the
previous header's value (for multiline old/new). Everything after the
`---` separator is the body, routed to the tool's primary content arg
(write->content, bash/repro_first->command, final->text, ...).

JSON replies are still accepted as a silent fallback for models that
ignore the format, but Markdown is the instructed and primary path —
judge verdicts, meeting critiques/revisions, and scorer picks are also
parsed as Markdown (see parse_md_verdict / parse_md_list / parse_md_winner).
JSON remains only where an external wire format forces it (provider
chat/model envelopes, MCP JSON-RPC) — never for model-authored content.

TOOL_SCHEMAS is the single registry feeding prompt text, validation, and
the dispatcher. Native-tool transports validate through the same registry.
"""
import json
import re


class ProtocolError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


TOOL_SCHEMAS = {
    "read": {"path": "str", "offset?": "int", "limit?": "int"},
    "edit": {"path": "str", "old": "str", "new": "str"},
    "edit_lines": {"path": "str", "start_line": "int", "end_line": "int", "content": "str"},
    "write": {"path": "str", "content": "str"},
    "bash": {"command": "str", "timeout_s?": "int"},
    "repo_map": {},
    "code_search": {"query": "str"},
    "context_pack": {"goal": "str"},
    "symbol_search": {"query": "str"},
    "call_graph": {"symbol?": "str"},
    "repro_first": {"command": "str"},
    "format_fix": {"path": "str"},
    "browser_search": {"query": "str"},
    "browser_open": {"ref": "str"},
    "browser_read": {"url": "str"},
    "browser_click": {"ref": "str"},
    "browser_fill": {"ref": "str", "value": "str"},
    "desktop_observe": {},
    "desktop_act": {"action": "str", "title": "str"},
}

RO_TOOLS = {"read", "repo_map", "code_search", "context_pack", "symbol_search",
            "call_graph", "browser_search", "browser_read", "desktop_observe"}


def sanitize_native_name(name: str) -> str:
    """Provider-wire-safe function name (^[a-zA-Z0-9_-]{1,64}$).
    `mcp:server:tool` colons would 400 strict providers; map them to
    underscores, and hash-truncate overlong names (stable per name)."""
    import hashlib as _hashlib
    clean = re.sub(r"[^A-Za-z0-9_-]", "_", str(name or "tool"))
    if len(clean) > 64:
        digest = _hashlib.sha256(str(name).encode()).hexdigest()[:8]
        clean = f"{clean[:55]}-{digest}"
    return clean


def native_tool_definitions(tool_subset=None, extra_tools=None):
    """OpenAI function-calling definitions derived from TOOL_SCHEMAS
    (single registry feeds prompt text, validation, AND native tool
    definitions — transport varies, validation doesn't)."""
    names = tool_subset if tool_subset is not None else list(TOOL_SCHEMAS)
    defs = []
    for name in names:
        schema = TOOL_SCHEMAS.get(name, {})
        props = {}
        required = []
        for k, typ in schema.items():
            req = not k.endswith("?")
            pname = k.rstrip("?")
            props[pname] = {"type": "integer" if typ == "int" else "string"}
            if req:
                required.append(pname)
        defs.append({"type": "function", "function": {
            "name": sanitize_native_name(name),
            "description": f"Kyoudai tool: {name}",
            "parameters": {"type": "object", "properties": props,
                           "required": required,
                           "additionalProperties": False}}})
    defs.append({"type": "function", "function": {
        "name": "final",
        "description": "Finish the task with a summary (max 3 short plain sentences)",
        "parameters": {"type": "object",
                       "properties": {"text": {"type": "string"}},
                       "required": ["text"],
                       "additionalProperties": False}}})
    for t in (extra_tools or []):
        defs.append({"type": "function", "function": {
            "name": sanitize_native_name(t.get("tool", "")),
            "description": t.get("description", ""),
            "parameters": {"type": "object", "properties": {},
                           "additionalProperties": True}}})
    return defs


def render_md_evidence(evidence: dict) -> str:
    """Markdown rendering of judge evidence (model-facing TEXT is
    markdown everywhere in v2; JSON is only a wire/parser fallback)."""
    parts = [f"# Task goal\n{evidence.get('goal', '')}"]
    if evidence.get("diff_excerpt"):
        parts.append(f"# Diff excerpt\n{evidence['diff_excerpt']}")
    parts.append(f"# Agent final answer\n{evidence.get('final_answer', '')}")
    parts.append(f"# Changed files\n{evidence.get('changed_files', 0)}")
    steps = evidence.get("steps") or []
    if steps:
        lines = []
        for s in steps:
            if isinstance(s, dict):
                lines.append(f"- {s.get('tool_name', '?')}: {s.get('status', '?')}")
            else:
                lines.append(f"- {s}")
        parts.append("# Steps\n" + "\n".join(lines))
    results = evidence.get("tool_results") or []
    if results:
        parts.append("# Recent tool results\n"
                     + "\n".join(f"- {r}" for r in results))
    return "\n\n".join(parts)[:4000]


def render_md_meeting(goal, pitches, critiques=None) -> str:
    """Markdown meeting payload (was JSON): goal, numbered pitches,
    optional critiques — all model-facing text stays markdown."""
    parts = [f"# Meeting goal\n{goal}", "# Pitches"]
    for i, pitch in enumerate(pitches or []):
        parts.append(f"## Pitch {i + 1}\n{pitch}")
    if critiques:
        parts.append("# Critiques")
        for i, critique in enumerate(critiques):
            parts.append(f"## Critique {i + 1}\n{critique}")
    return "\n\n".join(parts)


def render_md_summary(summary) -> str:
    """Markdown key/value rendering for arbitrary summary payloads
    (was JSON-dumped into judge prompts)."""
    if isinstance(summary, dict):
        lines = []
        for k in sorted(summary, key=str):
            v = summary[k]
            if isinstance(v, (list, tuple)):
                v = "; ".join(str(x)[:200] for x in v)[:600]
            else:
                v = str(v)[:600]
            lines.append(f"- **{k}**: {v}")
        return "\n".join(lines)[:3000]
    return str(summary)[:3000]


def render_native_system_prompt(goal: str) -> str:
    return (
        "You are Kyoudai, a coding agent working in a confined sandbox workspace.\n"
        f"Goal: {goal}\n"
        "Act by calling the provided tools (one call per turn). "
        "Call final with a summary when the goal is met or tests pass. "
        "Paths are relative to the workspace root. Edit requires the exact old text (occurs once); "
        "prefer edit_lines with line numbers from read output. "
        "Scope: smallest action completing the request, usually 1-3 calls. "
        "Never produce a plan or roadmap unless asked. If already satisfied, call final immediately."
    )


# Body (after ---) lands in this arg per tool.
PRIMARY_ARG = {
    "write": "content", "bash": "command", "repro_first": "command",
    "edit_lines": "content",
    "final": "text", "code_search": "query", "context_pack": "goal",
    "symbol_search": "query", "browser_search": "query",
    "browser_read": "url", "browser_open": "ref", "browser_click": "ref",
    "browser_fill": "ref", "read": "path",
    "format_fix": "path", "call_graph": "symbol", "desktop_act": "action",
}


def render_system_prompt(goal: str, extra_tools=None, tool_subset=None) -> str:
    # NOTE (measured live on DeepAICode2API lanes): the phrase "No prose
    # outside the block" and the ```action fence tag make several upstream
    # models return empty content. Keep this prompt in the lean shape below
    # (concrete ```md example, short) — verified working on glm/kimi lanes.
    lines = [
        "You are Kyoudai, a coding agent working in a confined sandbox workspace.",
        "Reply with exactly one fenced markdown block like:",
        "```md",
        "tool: write",
        "path: x.txt",
        "---",
        "hello",
        "```",
        "Nothing else.",
        "Headers are `key: value` lines before `---`; indent continuation lines by "
        "two spaces for multiline values (edit old/new). Body after `---` is file "
        "content (write), the command (bash), or your summary (final).",
        "Finish with tool: final when the goal is met.",
        f"Goal: {goal[:240]}",
        "Tools (header args; * = body arg):",
    ]
    names = tool_subset if tool_subset is not None else list(TOOL_SCHEMAS)
    for name in names:
        schema = TOOL_SCHEMAS.get(name, {})
        primary = PRIMARY_ARG.get(name)
        parts = [k + ("*" if k.rstrip("?") == primary else "") for k in schema]
        lines.append(f"  - {name}: " + (", ".join(parts) if parts else "(no args)"))
    for t in (extra_tools or []):
        lines.append(f"  - {t.get('tool')}: ...args as headers...  # mcp: {t.get('description', '')}")
    lines.append("Paths are relative to the workspace root. Edit needs the exact old text (occurs once). "
                 "Prefer edit_lines (line numbers from read's numbered output) when replacing whole lines — no verbatim copying needed.")
    lines.append("Use the read tool to read files (not bash cat/grep); use bash only to run tests and commands. "
                 "Plan your steps: investigate briefly, then edit, then verify — do not spend the whole budget reading.")
    lines.append(
        "Scope (hard): smallest action completing the request, usually 1-3 calls. "
        "Never produce a plan or roadmap unless asked. If already satisfied, reply final.")
    lines.append(
        "Style (hard): final is max 3 short sentences, no tables/lists/code dumps. "
        "State what changed and where.")
    return "\n".join(lines)


_ACTION_FENCE_RE = re.compile(r"```(?:action|md)[^\n]*\n(.*?)```", re.DOTALL)  # action kept for compat
_GENERIC_FENCE_RE = re.compile(r"```[^\n]*\n(.*?)```", re.DOTALL)
_TOOL_LINE_RE = re.compile(r"^#{0,6}\s*tool\s*:\s*\S+", re.MULTILINE)
_HEADER_RE = re.compile(r"^#{0,6}\s*([A-Za-z_][\w-]*)\s*:\s?(.*)$")


def _is_md_action(text: str) -> bool:
    if not isinstance(text, str) or not text.strip():
        return False
    if _ACTION_FENCE_RE.search(text):
        return True
    stripped = text.strip()
    first = stripped.splitlines()[0] if stripped.splitlines() else ""
    if _TOOL_LINE_RE.match(first):
        return True
    m = _GENERIC_FENCE_RE.search(text)
    if m:
        inner = m.group(1).strip().splitlines()
        if inner and _TOOL_LINE_RE.match(inner[0]):
            return True
    # A bare command fence (```bash ...) is a bash action in markdown form.
    if re.search(r"```(?:bash|sh|shell)[^\n]*\n", text):
        return True
    return False


def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        return v[1:-1]
    return v


def _md_unwrap(v: str) -> str:
    """Remove a whole-value markdown wrap: **bold**, __bold__, *italic*,
    or `code` around the entire value (other content untouched)."""
    v = v.strip()
    for pre, post in (("**", "**"), ("__", "__"), ("`", "`"), ("*", "*"), ("_", "_")):
        if len(v) > len(pre) + len(post) and v.startswith(pre) and v.endswith(post):
            inner = v[len(pre):-len(post)]
            if inner.strip():
                return inner.strip()
    return v


def _md_strip_emphasis(s: str) -> str:
    """Strip inline markdown emphasis/code from prose values (judge reasons,
    list items): **bold**, __bold__, *italic*, `code`, ~~strike~~.
    Unmatched markers and snake_case underscores are left alone."""
    s = re.sub(r"(\*\*|__)(.+?)\1", r"\2", str(s))
    s = re.sub(r"`([^`]+)`", r"\1", s)
    s = re.sub(r"~~(.+?)~~", r"\1", s)
    s = re.sub(r"\*([^*]+)\*", r"\1", s)
    return s.strip()


def parse_md_action(text: str) -> dict:
    """Parse a markdown action block into a validated action dict.

    ```md
    tool: write
    path: src/a.py
    ---
    <body>
    ```
    Headers before `---`; two-space-indented lines continue the previous
    header value. Body routes to the tool's primary arg (PRIMARY_ARG)."""
    if not isinstance(text, str) or not text.strip():
        raise ProtocolError("PARSE_ERROR", "empty model reply")
    bash_m = re.search(r"```(?:bash|sh|shell)[^\n]*\n(.*?)```", text, re.DOTALL)
    if bash_m and not _TOOL_LINE_RE.search(bash_m.group(1)):
        command = bash_m.group(1)
        if command.startswith("\n"):
            command = command[1:]
        if command.endswith("\n"):
            command = command[:-1]
        return _validate({"tool": "bash", "args": {"command": command}})
    m = _ACTION_FENCE_RE.search(text) or _GENERIC_FENCE_RE.search(text)
    block = m.group(1) if m else text.strip()
    headers = {}
    body_lines = []
    in_body = False
    current = None
    for line in block.splitlines():
        if in_body:
            body_lines.append(line)
            continue
        if line.strip() == "---":
            in_body = True
            continue
        if line.startswith("  ") and current is not None:
            cont = line[2:]
            headers[current] = headers[current] + "\n" + cont if headers[current] else cont
            continue
        hm = _HEADER_RE.match(line)
        if hm:
            current = hm.group(1).strip()
            headers[current] = _md_unwrap(_unquote(hm.group(2).strip()))
            continue
        if not line.strip():
            continue
        raise ProtocolError("PARSE_ERROR", f"unparsable action line: {line[:80]!r}")
    tool = headers.pop("tool", None)
    if not tool:
        raise ProtocolError("SCHEMA_ERROR", "action block requires a tool: header")
    args = dict(headers)
    body = "\n".join(body_lines)
    if body.startswith("\n"):
        body = body[1:]
    if body.endswith("\n"):
        body = body[:-1]
    primary = PRIMARY_ARG.get(tool)
    if body and primary:
        if primary not in args or tool == "final":
            args[primary] = body
    schema = TOOL_SCHEMAS.get(tool) or {}
    for k, v in list(args.items()):
        typ = schema.get(k) or schema.get(k + "?")
        if typ == "int" and isinstance(v, str):
            try:
                args[k] = int(v)
            except ValueError:
                pass  # _validate will raise the honest SCHEMA_ERROR
        elif tool.startswith("mcp:") and isinstance(v, str):
            if re.fullmatch(r"-?\d+", v):
                args[k] = int(v)
            elif v in ("true", "false"):
                args[k] = v == "true"
    return _validate({"tool": tool, "args": args})


def _json_obj_from(text: str):
    """Legacy fallback: first balanced {...} object parsed as JSON, or None."""
    if not isinstance(text, str):
        return None
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(text)):
        c = text[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                try:
                    return json.loads(text[start:i + 1])
                except json.JSONDecodeError:
                    return None
    return None


def parse_md_verdict(text: str):
    """(verdict, reason) from a markdown judge reply:
    `verdict: accept` + `reason: ...` lines. JSON fallback for legacy replies.
    Raises ValueError when no verdict is present (fail to human gate)."""
    if isinstance(text, str):
        vm = re.search(r"(?im)^\s*#{0,6}\s*verdict\s*:\s*(accept|reject)\b", text)
        if vm:
            rm = re.search(r"(?im)^\s*#{0,6}\s*reason\s*:\s*(.+)$", text)
            return vm.group(1).lower(), (_md_strip_emphasis(rm.group(1))[:200] if rm else "")
    obj = _json_obj_from(text)
    if isinstance(obj, dict) and obj.get("verdict") in ("accept", "reject"):
        return obj["verdict"], str(obj.get("reason", ""))[:200]
    raise ValueError("no verdict in judge reply")


def parse_md_list(text: str) -> list:
    """Markdown list items (meeting critiques & revised pitches): numbered
    (`1.`/`1)`), dash/star bullets, or table rows (`| # | critique |` —
    last cell wins, header/separator rows skipped). Inline emphasis and
    code spans are unwrapped. JSON fallback: first list value in {...}."""
    items = []
    if isinstance(text, str):
        for line in text.splitlines():
            lm = re.match(r"^\s*(?:\d+[.)]\s+|[-*]\s+)(.+)$", line)
            if lm:
                items.append(_md_strip_emphasis(lm.group(1)))
                continue
            stripped = line.strip()
            if stripped.startswith("|") and stripped.count("|") >= 2:
                cells = [c.strip() for c in stripped.strip("|").split("|")]
                if not cells or all(re.fullmatch(r":?-{2,}:?", c or "-") for c in cells):
                    continue  # separator row
                last = cells[-1]
                if last.lower() in ("critique", "pitch", "revised", "text", "item", "critiques"):
                    continue  # header row
                if last:
                    items.append(_md_strip_emphasis(last))
    if items:
        return items
    obj = _json_obj_from(text)
    if isinstance(obj, dict):
        for key in ("critiques", "revised", "items", "list"):
            if isinstance(obj.get(key), list):
                return [str(x) for x in obj[key]]
        for v in obj.values():
            if isinstance(v, list):
                return [str(x) for x in v]
    return []


def parse_md_winner(text: str):
    """(winner_index, reason) from a markdown scorer reply:
    `winner: <index>` + `reason: ...`. JSON fallback included."""
    if isinstance(text, str):
        wm = re.search(r"(?im)^\s*#{0,6}\s*winner\s*:\s*(\d+)", text)
        if wm:
            rm = re.search(r"(?im)^\s*#{0,6}\s*reason\s*:\s*(.+)$", text)
            return int(wm.group(1)), (_md_strip_emphasis(rm.group(1))[:200] if rm else "")
    obj = _json_obj_from(text)
    if isinstance(obj, dict) and "winner" in obj:
        try:
            return int(obj["winner"]), str(obj.get("reason", ""))[:200]
        except (TypeError, ValueError):
            pass
    raise ValueError("no winner in scorer reply")


def extract_action(text: str) -> dict:
    if not isinstance(text, str) or not text.strip():
        raise ProtocolError("PARSE_ERROR", "empty model reply")
    if _is_md_action(text):
        return parse_md_action(text)
    s = text.strip()
    if s.startswith("```"):
        lines = s.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].startswith("```"):
            lines = lines[:-1]
        s = "\n".join(lines).strip()
    start = s.find("{")
    if start < 0:
        raise ProtocolError("PARSE_ERROR", f"no JSON object in reply: {text[:160]!r}")
    depth = 0
    in_str = False
    esc = False
    for i in range(start, len(s)):
        c = s[i]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == '"':
                in_str = False
            continue
        if c == '"':
            in_str = True
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                chunk = s[start:i + 1]
                try:
                    obj = json.loads(chunk)
                except json.JSONDecodeError as e:
                    raise ProtocolError("PARSE_ERROR", f"invalid JSON: {e}")
                return _validate(obj)
    raise ProtocolError("PARSE_ERROR", "unbalanced braces in reply")


def _validate(obj) -> dict:
    if not isinstance(obj, dict) or "tool" not in obj or "args" not in obj:
        raise ProtocolError("SCHEMA_ERROR", 'reply must be {"tool": name, "args": {...}}')
    tool, args = obj["tool"], obj["args"]
    if not isinstance(args, dict):
        raise ProtocolError("SCHEMA_ERROR", "args must be an object")
    if tool == "final":
        if not isinstance(args.get("text"), str):
            raise ProtocolError("SCHEMA_ERROR", "final requires args.text string")
        return {"tool": "final", "args": args}
    if isinstance(tool, str) and tool.startswith("mcp:"):
        return {"tool": tool, "args": args}
    if tool not in TOOL_SCHEMAS:
        raise ProtocolError("SCHEMA_ERROR", f"unknown tool {tool!r}")
    allowed = {k.rstrip("?") for k in TOOL_SCHEMAS[tool]}
    unknown = [k for k in args if k not in allowed]
    if unknown:
        raise ProtocolError("SCHEMA_ERROR",
                            f"{tool} got unknown args {unknown} (allowed: {sorted(allowed)})")
    # Numeric bounds: a model must not be able to park the single task
    # slot with timeout_s=86400 or balloon reads with limit=10^9.
    if isinstance(args.get("timeout_s"), int):
        args["timeout_s"] = max(1, min(int(args["timeout_s"]), 300))
    if isinstance(args.get("limit"), int):
        args["limit"] = max(0, min(int(args["limit"]), 10000))
    if isinstance(args.get("offset"), int) and args["offset"] < 0:
        args["offset"] = 0
    for key, typ in TOOL_SCHEMAS[tool].items():
        required = not key.endswith("?")
        name = key.rstrip("?")
        if required and name not in args:
            raise ProtocolError("SCHEMA_ERROR", f"{tool} requires args.{name}")
        if name in args:
            v = args[name]
            if typ == "str" and not isinstance(v, str):
                raise ProtocolError("SCHEMA_ERROR", f"{tool}.args.{name} must be string")
            if typ == "int" and not isinstance(v, int):
                raise ProtocolError("SCHEMA_ERROR", f"{tool}.args.{name} must be int")
    return {"tool": tool, "args": args}


def render_md_action(action: dict) -> str:
    """Render an action dict as the markdown block the model is taught to
    emit (used for assistant history so the model sees one format only)."""
    tool = action.get("tool", "")
    args = action.get("args") or {}
    primary = PRIMARY_ARG.get(tool)
    lines = ["```md", f"tool: {tool}"]
    body = None
    for k, v in args.items():
        if k == primary:
            body = str(v)
            continue
        text_v = v if isinstance(v, str) else json.dumps(v)
        parts = text_v.split("\n")
        lines.append(f"{k}: {parts[0]}")
        for extra in parts[1:]:
            lines.append(f"  {extra}")
    if body is not None:
        lines.append("---")
        lines.append(body)
    lines.append("```")
    return "\n".join(lines)


def render_md_result(result: dict) -> str:
    """Render a tool-result envelope as markdown for model history.
    Scalar fields become `key: value` lines; lists become dash items;
    nested dicts flatten one level. Total damage capped by caller slice."""
    if not isinstance(result, dict):
        return f"## Tool result\n{result}"
    lines = ["## Tool result"]
    for k, v in result.items():
        if isinstance(v, dict):
            lines.append(f"{k}:")
            for sk, sv in v.items():
                lines.append(f"  - {sk}: {sv}")
        elif isinstance(v, list):
            lines.append(f"{k}:")
            for item in v:
                lines.append(f"  - {item}")
        elif v is None:
            lines.append(f"{k}: null")
        else:
            lines.append(f"{k}: {v}")
    return "\n".join(lines)


def clean_final_text(s, limit=300):
    """Refine a model final answer for display: drop markdown tables/fences/
    headers, join wrapped lines, cap length. Raw args stay in CAS/ledger."""
    out = []
    for line in str(s or "").splitlines():
        t = line.strip()
        if t.startswith("|"):
            if set(t) <= set("|-: "):
                continue
            cells = [c.strip() for c in t.strip("|").split("|") if c.strip()]
            if cells:
                out.append(", ".join(cells))
            continue
        if t.startswith("```"):
            continue
        t = re.sub(r"^#{1,6}\s*", "", t)
        t = _md_strip_emphasis(t).replace("**", "").replace("__", "")
        if t:
            out.append(t)
    text = re.sub(r"\s+", " ", " ".join(out)).strip()
    return text[:limit]
