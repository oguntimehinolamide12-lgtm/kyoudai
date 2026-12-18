"""Context compaction for the Kyoudai kernel loop.

The kernel keeps an OpenAI-style ``history`` list of
``{"role": ..., "content": ...}`` messages (assistant messages are markdown
action blocks, user messages include ``## Tool result`` markdown) and sends
it, together with a separately rendered system prompt, to the pilot on
every turn.  When the rough size of that context approaches the token
budget in ``limits.budget_tokens`` the older turns can be folded into a
single compact summary message *before* the budget governor pauses the
task.

This module is deliberately dependency-free and deterministic by default:

* :func:`estimate_tokens` is a chars/4 heuristic only -- it is an estimate,
  not a tokenizer.  It exists to decide *when* to compact, never to bill.
* :func:`extractive_summarize` builds a markdown summary purely from text
  already present in the messages (goal, tool outcomes, file paths,
  error lines, last assistant/final text).  It never invents facts and
  never needs a model call.
* An optional ``summarizer`` callable may be injected by the caller; if it
  raises or returns empty/non-string output the extractive path is used.

Kernel wiring (done later by the integrator) is expected to look like::

    budget = ContextBudget(total_tokens=int(cfg limits budget_tokens))
    system_prompt = render_system_prompt(goal0)
    history, did_compact, report = compact_if_needed(
        history, budget, system_prompt=system_prompt)
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any
from collections.abc import Callable, Iterable

__all__ = [
    "ContextBudget",
    "estimate_tokens",
    "should_compact",
    "compaction_report",
    "extractive_summarize",
    "compact_history",
    "compact_if_needed",
]

#: Compact once the estimated context exceeds this fraction of the budget.
COMPACTION_THRESHOLD_RATIO = 0.8

_SUMMARY_HEADER = "## Compacted context"
_SUMMARY_FOOTER = (
    "Older turns were summarized to save context. "
    "Continue from the recent turns below."
)
_GOAL_MAX_CHARS = 300

_KNOWN_EXTENSIONS = (
    ".py", ".md", ".toml", ".json", ".txt", ".rs", ".js", ".ts", ".tsx",
    ".jsx", ".css", ".html", ".htm", ".sh", ".yaml", ".yml", ".cfg",
    ".ini", ".sql", ".go", ".java", ".c", ".h", ".cpp", ".rb",
)

_TOOL_NAME_RE = re.compile(r"(?m)^[ \t]*tool:[ \t]*([A-Za-z0-9_.-]+)")
_FINAL_TOOL_RE = re.compile(r"(?m)^[ \t]*tool:[ \t]*final\b")
_TEXT_HEADER_RE = re.compile(r"(?m)^[ \t]*text:[ \t]*(.*)$")
_PATH_TOKEN_RE = re.compile(r"[^\s\"'`()\[\]{}|,;<>]+")


def _coerce_nonnegative_int(value: Any, default: int) -> int:
    if value is None:
        return default
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return default


@dataclass
class ContextBudget:
    """Token-budget knobs for compaction.

    Attributes:
        total_tokens: overall context budget (kernel
            ``limits.budget_tokens``, default 80000).  Compaction fires
            above 80% of this.
        recent_turns_keep: number of most-recent *messages* kept verbatim
            after the summary message.
        summary_max_chars: cap applied to the summary (for
            :func:`extractive_summarize` via its ``max_chars`` argument;
            in :func:`compact_history` the whole summary message,
            including its fixed header/footer, is kept within this when
            the fixed wrapper itself fits).
    """

    total_tokens: int = 80000
    recent_turns_keep: int = 6
    summary_max_chars: int = 4000

    def __post_init__(self) -> None:
        self.total_tokens = _coerce_nonnegative_int(self.total_tokens, 80000)
        self.recent_turns_keep = _coerce_nonnegative_int(
            self.recent_turns_keep, 6)
        self.summary_max_chars = _coerce_nonnegative_int(
            self.summary_max_chars, 4000)


def _coerce_budget(budget: Any) -> ContextBudget:
    """Accept a ContextBudget (normal case), an int total, a dict of
    limits, or any object exposing the relevant attributes."""
    if isinstance(budget, ContextBudget):
        return budget
    if budget is None:
        return ContextBudget()
    if isinstance(budget, bool):
        return ContextBudget()
    if isinstance(budget, (int, float)):
        return ContextBudget(total_tokens=_coerce_nonnegative_int(budget, 80000))
    if isinstance(budget, dict):
        return ContextBudget(
            total_tokens=budget.get(
                "total_tokens", budget.get("budget_tokens", 80000)),
            recent_turns_keep=budget.get(
                "recent_turns_keep", budget.get("recent_keep", 6)),
            summary_max_chars=budget.get(
                "summary_max_chars", budget.get("max_summary_chars", 4000)),
        )
    return ContextBudget(
        total_tokens=getattr(
            budget, "total_tokens", getattr(budget, "budget_tokens", 80000)),
        recent_turns_keep=getattr(budget, "recent_turns_keep", 6),
        summary_max_chars=getattr(budget, "summary_max_chars", 4000),
    )


# ---------------------------------------------------------------------------
# Message helpers
# ---------------------------------------------------------------------------

def _message_text(message: Any) -> str:
    """Best-effort plain text of one message (str content in practice)."""
    if isinstance(message, str):
        return message
    if isinstance(message, dict):
        content = message.get("content", "")
        if isinstance(content, str):
            return content
        if isinstance(content, (list, tuple)):
            parts = []
            for part in content:
                if isinstance(part, str):
                    parts.append(part)
                elif isinstance(part, dict):
                    parts.append(str(
                        part.get("text") or part.get("content") or ""))
                else:
                    parts.append(str(part))
            return "\n".join(parts)
        if content is None:
            return ""
        return str(content)
    content = getattr(message, "content", None)
    if isinstance(content, str):
        return content
    if content is not None:
        return _message_text({"content": content})
    return str(message)


def _message_role(message: Any) -> str:
    if isinstance(message, dict):
        return str(message.get("role", "") or "").strip().lower()
    return str(getattr(message, "role", "") or "").strip().lower()


def _normalize_messages(messages: Any) -> list:
    if messages is None:
        return []
    if isinstance(messages, dict):
        return [messages]
    if isinstance(messages, str):
        return [{"role": "user", "content": messages}]
    if isinstance(messages, (list, tuple)):
        return list(messages)
    try:
        return list(messages)  # type: ignore[arg-type]
    except TypeError:
        return [messages]


def _goal_line_text(text: Any) -> str:
    """Collapsed goal text with any leading ``Goal:`` prefix removed, so
    re-adding the prefix never yields ``Goal: Goal: ...``."""
    collapsed = _single_line(text, _GOAL_MAX_CHARS)
    return re.sub(r"^(?:goal:\s*)+", "", collapsed, flags=re.IGNORECASE)


def _single_line(text: Any, limit: int) -> str:
    """Collapse whitespace to one line, truncated to at most ``limit``."""
    collapsed = " ".join(str(text or "").split())
    if limit <= 0:
        return ""
    if len(collapsed) <= limit:
        return collapsed
    if limit == 1:
        return collapsed[:1]
    return collapsed[:limit - 1].rstrip() + "…"


def _truncate_middle(text: str, max_chars: int) -> str:
    """Bound ``text`` to ``max_chars``, keeping head and tail around a
    truncation marker so leading (goal/outcomes) and trailing
    (errors/finals) facts survive."""
    if max_chars is None:
        return text
    try:
        max_chars = int(max_chars)
    except (TypeError, ValueError, OverflowError):
        return text
    if max_chars <= 0:
        return ""
    if len(text) <= max_chars:
        return text
    marker = "\n…[truncated]\n"
    if max_chars <= len(marker):
        return text[:max_chars]
    keep = max_chars - len(marker)
    head_len = (keep + 1) // 2
    tail_len = keep - head_len
    tail = text[-tail_len:] if tail_len > 0 else ""
    return text[:head_len] + marker + tail


# ---------------------------------------------------------------------------
# Token estimation / budget reporting
# ---------------------------------------------------------------------------

def estimate_tokens(text_or_messages: Any) -> int:
    """Rough token estimate: total characters // 4.

    This is a heuristic estimate (no tokenizer, no network/LLM), intended
    only to decide when context is *approaching* the budget.  Accepts a
    string, a single message dict, or a list/tuple of messages (their
    content text is summed).  Always returns an ``int >= 0``.
    """
    if text_or_messages is None:
        return 0
    if isinstance(text_or_messages, str):
        return len(text_or_messages) // 4
    if isinstance(text_or_messages, (list, tuple)):
        total_chars = sum(len(_message_text(m)) for m in text_or_messages)
        return total_chars // 4
    if isinstance(text_or_messages, dict):
        return len(_message_text(text_or_messages)) // 4
    return len(_message_text(text_or_messages)) // 4


def _estimated_total(messages: Any, system_prompt: Any = "") -> int:
    total = 0
    if system_prompt:
        total += estimate_tokens(system_prompt)
    if messages is not None:
        total += estimate_tokens(messages)
    return total


def should_compact(messages: Any, budget: Any, system_prompt: Any = "") -> bool:
    """True when estimated (system prompt + messages) tokens exceed
    80% of ``budget.total_tokens``."""
    coerced = _coerce_budget(budget)
    estimated = _estimated_total(messages, system_prompt)
    return estimated > COMPACTION_THRESHOLD_RATIO * coerced.total_tokens


def compaction_report(
    messages: Any, budget: Any, system_prompt: Any = ""
) -> dict:
    """Measured numbers only for the (pre-compaction) history.

    Returns exactly ``{estimated_tokens, budget_tokens, ratio,
    should_compact, message_count}`` where ``estimated_tokens`` covers the
    system prompt plus the messages and ``ratio`` is
    ``estimated_tokens / budget_tokens`` (0.0 when the budget is 0).
    """
    coerced = _coerce_budget(budget)
    estimated = _estimated_total(messages, system_prompt)
    budget_tokens = coerced.total_tokens
    ratio = (estimated / budget_tokens) if budget_tokens > 0 else 0.0
    return {
        "estimated_tokens": estimated,
        "budget_tokens": budget_tokens,
        "ratio": ratio,
        "should_compact": estimated > COMPACTION_THRESHOLD_RATIO * budget_tokens,
        "message_count": len(_normalize_messages(messages)),
    }


# ---------------------------------------------------------------------------
# Extractive summarization (deterministic, no model call, no invented facts)
# ---------------------------------------------------------------------------

def _is_path_like(token: str) -> bool:
    if not token or len(token) < 3:
        return False
    if "://" in token or any(ch.isspace() for ch in token):
        return False
    if "/" in token:
        core = token.rstrip("/")
        if not core:
            return False
        last = core.rsplit("/", 1)[-1]
        if not last or last in (".", ".."):
            return False
        if not any(ch.isalnum() for ch in last):
            return False
        if token.startswith(("/", "~/", "./", "../")):
            return True
        # e.g. src/a.py -- file name carrying an extension.
        if "." in last[1:]:
            ext = last.rsplit(".", 1)[-1]
            if ext and all(ch.isalnum() or ch in "_-" for ch in ext):
                return True
        # e.g. tests/fixtures/blob -- deeper than a mere "and/or".
        if token.count("/") >= 2:
            return True
        return False
    # Bare filename with a known extension, e.g. config.toml.
    if "." not in token[1:]:
        return False
    if not (token[0].isalnum() or token[0] in "._"):
        return False
    lower = token.lower()
    return lower.endswith(_KNOWN_EXTENSIONS)


def _clean_path_candidate(token: str) -> str:
    token = token.strip().strip("\"'`")
    token = token.lstrip("-*#•>")
    token = token.rstrip(".,;:!?")
    return token


def _extract_file_paths(text: str) -> list:
    paths: list = []
    seen: set = set()
    for match in _PATH_TOKEN_RE.finditer(text):
        token = _clean_path_candidate(match.group(0))
        if not token or "://" in token:
            continue
        # Drop trailing :line:col style suffixes from real paths.
        if "/" in token or "." in token:
            token = re.sub(r"(?::\d+)+$", "", token)
        token = _clean_path_candidate(token)
        if not token:
            continue
        # Prefer a colon-split segment ("path:src/a.py" -> "src/a.py"),
        # then fall back to the whole token.
        candidates = []
        if ":" in token:
            candidates.extend(p for p in token.split(":") if p)
        candidates.append(token)
        chosen = None
        for candidate in candidates:
            candidate = _clean_path_candidate(candidate)
            if _is_path_like(candidate):
                chosen = candidate
                break
        if chosen is not None and chosen not in seen:
            seen.add(chosen)
            paths.append(chosen)
    return paths


def _assistant_final_text(text: str) -> str | None:
    """Extract the body of a ``tool: final`` assistant block, if any."""
    if not _FINAL_TOOL_RE.search(text):
        return None
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        if line.strip() == "---":
            body_lines = []
            for rest in lines[idx + 1:]:
                if rest.strip().startswith("```"):
                    break
                body_lines.append(rest)
            cleaned = _single_line("\n".join(body_lines), 260)
            if cleaned:
                return cleaned
            break
    match = _TEXT_HEADER_RE.search(text)
    if match:
        cleaned = _single_line(match.group(1), 260)
        if cleaned:
            return cleaned
    return _single_line(text, 260) or None


def extractive_summarize(messages: Any, max_chars: int = 4000) -> str:
    """Deterministically summarize ``messages`` from their own text only.

    Builds markdown sections, in order: a ``Goal:`` line (first user
    content, truncated), per-tool outcome lines parsed from
    ``## Tool result`` blocks (``status:``/``summary:`` lines, paired with
    the preceding assistant ``tool:`` name when present), path-like file
    tokens mentioned anywhere, lines containing ``error``/``failed``
    (truncated), and last assistant final text(s) (``tool: final`` bodies,
    falling back to the last plain-prose assistant message; tool-action
    bodies such as file writes are excluded).  System-role messages are
    ignored -- the system prompt lives outside ``history``.

    The result is bounded to ``max_chars`` by truncating the middle with a
    marker, keeping head and tail.  No fact is invented: every line is
    copied or directly parsed from the input messages.
    """
    if max_chars is None:
        max_chars = 4000
    try:
        max_chars = int(max_chars)
    except (TypeError, ValueError, OverflowError):
        max_chars = 4000
    if max_chars <= 0:
        return ""

    msgs = [m for m in _normalize_messages(messages)
            if _message_role(m) != "system"]
    if not msgs:
        return ""

    goal = ""
    for msg in msgs:
        if _message_role(msg) == "user":
            text = _message_text(msg)
            if text.strip():
                goal = _goal_line_text(text)
                break

    tool_outcomes: list = []
    seen_outcomes: set = set()
    files: list = []
    seen_files: set = set()
    errors: list = []
    seen_errors: set = set()
    finals: list = []
    seen_finals: set = set()
    finals_are_final = False
    last_assistant_text = ""
    last_tool = None

    for msg in msgs:
        role = _message_role(msg)
        text = _message_text(msg)
        if not text:
            continue

        if role == "assistant":
            tool_match = _TOOL_NAME_RE.search(text)
            if tool_match:
                last_tool = tool_match.group(1).strip("`*")
            final_text = _assistant_final_text(text)
            if final_text is not None:
                finals_are_final = True
                if final_text not in seen_finals:
                    seen_finals.add(final_text)
                    finals.append(final_text)
            # Fallback only for plain-prose assistant text.  A tool-action
            # block's body (e.g. a file write) must not leak into the
            # summary; its tool name/path are captured elsewhere.
            if final_text is None and not _TOOL_NAME_RE.search(text):
                cleaned = _single_line(text, 260)
                if cleaned:
                    last_assistant_text = cleaned

        if role == "user" and "## Tool result" in text:
            status = None
            summary = None
            first_detail = ""
            for raw_line in text.splitlines():
                line = raw_line.strip()
                if not line or line == "## Tool result":
                    continue
                lower = line.lower()
                if status is None and lower.startswith("status:"):
                    status = line.split(":", 1)[1].strip()
                elif summary is None and lower.startswith("summary:"):
                    summary = line.split(":", 1)[1].strip()
                elif not first_detail:
                    first_detail = line
            details = []
            if status:
                details.append("status: " + _single_line(status, 120))
            if summary:
                details.append("summary: " + _single_line(summary, 180))
            elif first_detail:
                details.append(_single_line(first_detail, 200))
            head = "- Tool result"
            if last_tool:
                head += " " + last_tool
            outcome = head + (": " + "; ".join(details) if details else "")
            if outcome not in seen_outcomes:
                seen_outcomes.add(outcome)
                tool_outcomes.append(outcome)

        for path in _extract_file_paths(text):
            if path not in seen_files:
                seen_files.add(path)
                files.append(path)

        for raw_line in text.splitlines():
            lower = raw_line.lower()
            if "error" in lower or "failed" in lower:
                cleaned_line = _single_line(raw_line, 220)
                if cleaned_line and cleaned_line not in seen_errors:
                    seen_errors.add(cleaned_line)
                    errors.append("- " + cleaned_line)

    if not finals and last_assistant_text:
        finals = [last_assistant_text]
        finals_are_final = False

    sections: list = []
    if goal:
        sections.append("Goal: " + goal)
    if tool_outcomes:
        sections.append("Tool outcomes:\n" + "\n".join(tool_outcomes))
    if files:
        sections.append(
            "Files mentioned:\n" + "\n".join("- " + p for p in files))
    if errors:
        sections.append("Errors:\n" + "\n".join(errors))
    if finals:
        label = "Assistant finals:" if finals_are_final else "Last assistant:"
        sections.append(label + "\n" + "\n".join("- " + t for t in finals))

    if not sections:
        return ""
    return _truncate_middle("\n\n".join(sections), max_chars)


# ---------------------------------------------------------------------------
# Compaction
# ---------------------------------------------------------------------------

def _goal_text(messages: Iterable) -> str:
    for msg in messages:
        if _message_role(msg) == "user":
            text = _message_text(msg)
            if text.strip():
                return _goal_line_text(text)
    return ""


def _ensure_goal_header(summary: str, messages: Iterable) -> str:
    """Fold the first user (goal) message into the summary header.

    Already-present goals (the extractive path emits ``Goal: ...``) are
    left untouched; a paraphrasing model summary gets the verbatim goal
    prepended so the goal is never silently dropped.
    """
    goal = _goal_text(messages)
    if not goal:
        return summary
    collapsed_summary = " ".join(summary.split())
    if goal in collapsed_summary:
        return summary
    if summary:
        return "Goal: " + goal + "\n\n" + summary
    return "Goal: " + goal


def _build_summary(
    messages_to_summarize: list,
    budget: ContextBudget,
    summarizer: Callable | None = None,
) -> str:
    summary: str | None = None
    if summarizer is not None:
        try:
            candidate = summarizer(list(messages_to_summarize))
        except Exception:  # noqa: BLE001 -- any failure falls back
            candidate = None
        if isinstance(candidate, str) and candidate.strip():
            summary = candidate.strip()
    if summary is None:
        summary = extractive_summarize(
            messages_to_summarize, budget.summary_max_chars)
    summary = _ensure_goal_header(summary, messages_to_summarize)
    if len(summary) > budget.summary_max_chars:
        summary = _truncate_middle(summary, budget.summary_max_chars)
    return summary


def compact_history(
    messages: Any,
    budget: Any,
    summarizer: Callable | None = None,
) -> list:
    """Return a compacted copy of ``history``:
    ``[summary_user_message, *recent_turns]``.

    The last ``budget.recent_turns_keep`` messages are kept verbatim (same
    objects).  Everything before them is summarized; the first user (goal)
    message, when present in the summarized prefix, is folded into the
    summary as a ``Goal: ...`` header rather than dropped.  Leading
    ``system`` messages, if any were (unusually) stored inside the list,
    are preserved verbatim ahead of the summary -- in normal kernel use
    the system prompt is external and unaffected.

    If there is nothing to compact (``len(messages) <=
    recent_turns_keep + 1``) a shallow copy of the input list, with the
    same message objects, is returned unchanged.

    The summary message has role ``"user"`` and content::

        ## Compacted context
        <summary>

        Older turns were summarized to save context. Continue from the recent turns below.

    ``summarizer``, when given, is called as
    ``summarizer(messages_to_summarize) -> str``; on any exception, empty
    or non-string result, or over-length output (capped to
    ``budget.summary_max_chars``), this falls back to / is bounded like
    :func:`extractive_summarize`.
    """
    coerced = _coerce_budget(budget)
    msgs = _normalize_messages(messages)
    keep = coerced.recent_turns_keep
    if len(msgs) <= keep + 1:
        return list(msgs)

    # Preserve any leading system messages verbatim (normally none: the
    # kernel keeps the system prompt outside `history`).
    prefix: list = []
    start = 0
    while start < len(msgs) and _message_role(msgs[start]) == "system":
        prefix.append(msgs[start])
        start += 1
    if start >= len(msgs):
        return list(msgs)

    if keep > 0:
        recent = msgs[-keep:]
        to_summarize = msgs[start:len(msgs) - keep]
    else:
        recent = []
        to_summarize = msgs[start:]
    if not to_summarize:
        return list(msgs)

    # Keep the whole summary message within summary_max_chars when the
    # fixed header/footer wrapper fits inside it; otherwise (a cap smaller
    # than the mandatory wrapper) cap the body itself at the budget value.
    overhead = len(_SUMMARY_HEADER) + 1 + 2 + len(_SUMMARY_FOOTER)
    if coerced.summary_max_chars > overhead:
        effective_budget = ContextBudget(
            total_tokens=coerced.total_tokens,
            recent_turns_keep=coerced.recent_turns_keep,
            summary_max_chars=coerced.summary_max_chars - overhead,
        )
    else:
        effective_budget = coerced
    summary = _build_summary(to_summarize, effective_budget, summarizer)
    content = (
        _SUMMARY_HEADER + "\n" + summary + "\n\n" + _SUMMARY_FOOTER
    )
    return [*prefix, {"role": "user", "content": content}, *recent]


def compact_if_needed(
    messages: Any,
    budget: Any,
    system_prompt: Any = "",
    summarizer: Callable | None = None,
) -> tuple:
    """Kernel-loop convenience, callable every turn.

    Returns ``(messages, did_compact, report)`` where ``report`` is the
    pre-compaction :func:`compaction_report` (so a caller logging it sees
    the size that triggered compaction) and ``did_compact`` is True only
    when the returned list actually differs from the input.  When no
    compaction is needed (or nothing is summarizable) the returned list is
    a shallow copy of the input with the same message objects.
    """
    coerced = _coerce_budget(budget)
    msgs = _normalize_messages(messages)
    report = compaction_report(msgs, coerced, system_prompt=system_prompt)
    if not report["should_compact"]:
        return (list(msgs), False, report)
    compacted = compact_history(msgs, coerced, summarizer=summarizer)
    did_compact = compacted != msgs
    return (compacted, did_compact, report)
