"""Mahoraga adaptation core: governed ANALYZE -> PLAN -> ACT -> VERIFY -> ADAPT.

This module is the adaptation half of Kyoudai's governed self-modification
loop.  It owns *decisions and bookkeeping only*: it never executes tools,
never writes files, and never mutates the frozen goal contract.  Execution
(ACT, at a human DiffGate for code tasks) and verification oracles
(type oracle + judge + supervisor) live in the integrator/kernel and are
injected by the caller.  A skipped judge is NOT a pass anywhere here.

GoalContract schema (a plain dict)::

    {
      "goal": str,                       # non-empty
      "task_type": "bugfix" | "feature",
      "pass_criteria": [                 # non-empty list
          {"kind": "repro_flip" | "tests_green" | "judge_accept"
                  | "acceptance_tests" | "in_scope_diff" | "custom",
           "detail": str},
          ...
      ],
      "budget": {
          "max_steps": int > 0,
          "max_tokens": int > 0,
          "max_wall_s": number > 0,
          "max_adaptations": int, 0 <= v <= MAX_ADAPTATIONS_CAP,
      },
      "scope": [str, ...],               # non-empty list of paths/globs
    }

Per-type mandatory criteria (never invented by this module; unclear goals
ticket to a human instead):

* bugfix  requires kinds {repro_flip, tests_green, judge_accept}
  (reproduction flips fail -> pass, tests green, judge accepts);
* feature requires kinds {acceptance_tests, judge_accept}
  (``in_scope_diff`` is honoured as an extra criterion when present).

Unknown task_type is invalid -- that is the ticket path, not a licence to
invent criteria.

Adaptation mutation mapping (fingerprint substring -> the ONE dimension
mutated).  ``next_mutation`` changes exactly one dimension, deterministically:

* "tool_not_found" / "tool_missing" / "unknown_tool" / "no_such_tool"
      -> dimension "tool"
* "wrong_skill" / "skill_missing" / "skill_not_found" / "no_skill"
      -> dimension "skill"
* "timeout" / "timed_out" / "too_slow" / "time_limit"
      -> dimension "parameter"
* "invalid_parameter" / "bad_parameter" / "parameter_error" /
  "invalid_argument" / "bad_argument"
      -> dimension "parameter"
* "out_of_order" / "wrong_order" / "sequence_error" / "order_error"
      -> dimension "order"
* "wrong_file" / "wrong_path" / "missing_context" / "context_missing"
  / "wrong_context"
      -> dimension "context"
* "judge_reject" / "judge_rejected"
      -> dimension "context"  (re-judge with fuller context)

Unclassified fingerprints rotate deterministically through
(tool, skill, parameter, order, context) by failure count.  A tried list of
(dimension, value) strategy pairs (the ban list) is kept: a mutation never
repeats a banned or already-issued (dimension, value) pair.

Nothing in this module raises on expected failure paths; wrong shapes
return honest status dicts.
"""

from __future__ import annotations

import copy
import hashlib
import re
from collections import Counter

__all__ = [
    "GoalContract",
    "MAX_ADAPTATIONS_CAP",
    "DEFAULT_MAX_ADAPTATIONS",
    "CRITERION_KINDS",
    "REQUIRED_CRITERIA",
    "DIMENSIONS",
    "validate_contract",
    "make_contract",
    "Analyzer",
    "AdaptationLoop",
    "should_escalate",
    "fingerprint_failure",
]

# A GoalContract is a plain dict with the schema documented above.
GoalContract = dict

MAX_ADAPTATIONS_CAP = 10
DEFAULT_MAX_ADAPTATIONS = 5

CRITERION_KINDS = {
    "repro_flip",
    "tests_green",
    "judge_accept",
    "acceptance_tests",
    "in_scope_diff",
    "custom",
}

REQUIRED_CRITERIA = {
    "bugfix": {"repro_flip", "tests_green", "judge_accept"},
    "feature": {"acceptance_tests", "judge_accept"},
}

DIMENSIONS = ("tool", "skill", "parameter", "order", "context")

DIMENSION_CANDIDATES = {
    "tool": ["grep", "read", "shell", "edit", "write", "webfetch"],
    "skill": ["focused", "general", "repo_intel", "test_runner"],
    "parameter": [
        "timeout=60",
        "timeout=120",
        "timeout=300",
        "max_retries=3",
        "batch=1",
        "batch=5",
    ],
    "order": ["sequential", "tests_first", "repro_first", "parallel", "reverse"],
    "context": ["scope_only", "scope_plus_tests", "expanded", "narrow", "siblings"],
}

# (substrings, dimension, reason) -- first match wins.
_FINGERPRINT_DIMENSION_MAP = (
    (
        ("tool_not_found", "tool_missing", "unknown_tool", "no_such_tool"),
        "tool",
        "fingerprint indicates the tool is unavailable; switch tool",
    ),
    (
        ("wrong_skill", "skill_missing", "skill_not_found", "no_skill", "missing_skill"),
        "skill",
        "fingerprint indicates the wrong/no skill was used; switch skill",
    ),
    (
        ("timeout", "timed_out", "too_slow", "time_limit"),
        "parameter",
        "fingerprint indicates a timeout; adjust the timeout/size parameter",
    ),
    (
        (
            "invalid_parameter",
            "bad_parameter",
            "parameter_error",
            "invalid_argument",
            "bad_argument",
        ),
        "parameter",
        "fingerprint indicates a bad parameter; adjust parameters",
    ),
    (
        ("out_of_order", "wrong_order", "sequence_error", "order_error"),
        "order",
        "fingerprint indicates steps ran in the wrong order; reorder steps",
    ),
    (
        (
            "wrong_file",
            "wrong_path",
            "missing_context",
            "context_missing",
            "wrong_context",
        ),
        "context",
        "fingerprint indicates wrong/missing context; change context selection",
    ),
    (
        ("judge_reject", "judge_rejected"),
        "context",
        "judge rejected the attempt; retry with fuller context",
    ),
)

_BUGFIX_TERMS = {
    "fix", "fixes", "fixed", "fixing", "bug", "bugs", "buggy", "crash",
    "crashes", "crashed", "error", "errors", "fail", "fails", "failed",
    "failing", "failure", "failures", "regression", "broken", "repair",
    "repairs", "patch", "patches", "exception", "traceback", "wrong",
    "incorrect", "crashes", "reproduce", "reproduces", "defect", "fault",
}

_FEATURE_TERMS = {
    "add", "adds", "added", "feature", "features", "implement", "implements",
    "implementing", "new", "create", "creates", "build", "builds",
    "support", "supports", "enable", "enables", "allow", "allows",
    "introduce", "introduces", "develop", "extend", "extends",
}

_STOPWORDS = {
    "the", "a", "an", "in", "on", "of", "to", "for", "and", "or", "is",
    "are", "it", "its", "this", "that", "with", "please", "make", "do",
    "does", "be", "as", "at", "by", "from", "into", "our", "we", "you",
}

_OUTCOMES = {"pass", "fail", "judge_reject", "error"}


# ---------------------------------------------------------------------------
# Contract validation
# ---------------------------------------------------------------------------


def _is_int_like(value) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return True
    return isinstance(value, float) and value.is_integer()


def _is_number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def make_contract(goal, task_type, pass_criteria, budget=None, scope=None):
    """Build a GoalContract dict with a sane default budget."""
    merged_budget = {
        "max_steps": 25,
        "max_tokens": 200000,
        "max_wall_s": 1800,
        "max_adaptations": DEFAULT_MAX_ADAPTATIONS,
    }
    if isinstance(budget, dict):
        merged_budget.update(budget)
    return {
        "goal": goal,
        "task_type": task_type,
        "pass_criteria": list(pass_criteria or []),
        "budget": merged_budget,
        "scope": list(scope or []),
    }


def validate_contract(c):
    """Validate a GoalContract dict.  Never raises.

    Returns ``{"valid": bool, "errors": [str, ...]}``.
    """
    errors = []
    try:
        if not isinstance(c, dict):
            return {"valid": False, "errors": ["contract: expected a dict"]}

        goal = c.get("goal")
        if not isinstance(goal, str) or not goal.strip():
            errors.append("goal: required non-empty string")

        task_type = c.get("task_type")
        if task_type not in REQUIRED_CRITERIA:
            errors.append(
                "task_type: must be 'bugfix' or 'feature' "
                "(unknown type tickets to a human; criteria are never invented)"
            )
            task_type = None

        criteria = c.get("pass_criteria")
        kinds_present = set()
        if not isinstance(criteria, list) or not criteria:
            errors.append("pass_criteria: required non-empty list")
        else:
            for index, entry in enumerate(criteria):
                kind = None
                detail = None
                if isinstance(entry, dict):
                    kind = entry.get("kind")
                    detail = entry.get("detail")
                elif isinstance(entry, str):
                    kind = entry
                else:
                    errors.append(
                        "pass_criteria[%d]: expected {kind, detail} dict" % index
                    )
                    continue
                if detail is not None and not isinstance(detail, str):
                    errors.append("pass_criteria[%d].detail: expected string" % index)
                if not isinstance(kind, str) or kind not in CRITERION_KINDS:
                    errors.append(
                        "pass_criteria[%d].kind: unsupported criterion kind %r"
                        % (index, kind)
                    )
                    continue
                kinds_present.add(kind)
            if task_type is not None:
                for required_kind in sorted(
                    REQUIRED_CRITERIA[task_type] - kinds_present
                ):
                    errors.append(
                        "pass_criteria: %s requires a '%s' criterion"
                        % (task_type, required_kind)
                    )

        budget = c.get("budget")
        if not isinstance(budget, dict):
            errors.append("budget: required dict")
        else:
            for key in ("max_steps", "max_tokens", "max_wall_s", "max_adaptations"):
                if key not in budget:
                    errors.append("budget.%s: required" % key)
            for key in ("max_steps", "max_tokens"):
                if key in budget:
                    value = budget[key]
                    if not _is_int_like(value) or value <= 0:
                        errors.append("budget.%s: must be a positive integer" % key)
            if "max_wall_s" in budget:
                value = budget["max_wall_s"]
                if not _is_number(value) or value <= 0:
                    errors.append("budget.max_wall_s: must be a positive number")
            if "max_adaptations" in budget:
                value = budget["max_adaptations"]
                if not _is_int_like(value) or not (
                    0 <= value <= MAX_ADAPTATIONS_CAP
                ):
                    errors.append(
                        "budget.max_adaptations: must be an integer between "
                        "0 and %d" % MAX_ADAPTATIONS_CAP
                    )

        scope = c.get("scope")
        if not isinstance(scope, list) or not scope:
            errors.append("scope: required non-empty list of paths/globs")
        else:
            for index, item in enumerate(scope):
                if not isinstance(item, str) or not item.strip():
                    errors.append("scope[%d]: expected non-empty string" % index)

    except Exception as exc:  # never raise on a malformed contract
        errors.append("contract: invalid (%s)" % exc)
    return {"valid": not errors, "errors": errors}


def _criteria_unclear(contract) -> bool:
    """True when a contract's criteria/type are unclear (ticket path)."""
    if not isinstance(contract, dict):
        return True
    if contract.get("unclear") is True:
        return True
    validation = validate_contract(contract)
    return any(
        err.startswith("pass_criteria") or err.startswith("task_type")
        for err in validation["errors"]
    )


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------


def _tokens(text):
    return re.findall(r"[a-z0-9_]+", str(text or "").lower())


def _goal_text(goal) -> str:
    if isinstance(goal, dict):
        for key in ("goal", "title", "prompt", "description"):
            if goal.get(key):
                return str(goal[key])
        return ""
    return str(goal or "")


def _skill_name_and_text(entry):
    if isinstance(entry, dict):
        name = (
            entry.get("name")
            or entry.get("id")
            or entry.get("skill")
            or ""
        )
        parts = [str(name)]
        for key in ("description", "when_to_use", "summary"):
            if entry.get(key):
                parts.append(str(entry[key]))
        for key in ("tags", "keywords", "terms", "triggers"):
            value = entry.get(key)
            if isinstance(value, (list, tuple, set)):
                parts.extend(str(v) for v in value)
            elif value:
                parts.append(str(value))
        return str(name), " ".join(parts)
    return str(entry), str(entry)


class Analyzer:
    """Deterministic keyword analyzer: task-type guess + ranked skills.

    Unknown/vague goals are reported honestly as ``unclear=True`` with a
    ticket_reason; this class never invents pass criteria.
    """

    def __init__(self, registry_skills=None):
        self.registry_skills = list(registry_skills or [])

    def _rank_skills(self, goal_terms):
        goal_set = set(goal_terms)
        scored = []
        for index, entry in enumerate(self.registry_skills):
            _name, text = _skill_name_and_text(entry)
            skill_tokens = set(_tokens(text))
            score = len(goal_set & skill_tokens)
            if score > 0:
                scored.append((-score, index, entry))
        scored.sort(key=lambda item: (item[0], item[1]))
        return [entry for _neg, _idx, entry in scored]

    def analyze(self, goal, success_criteria_hint=None):
        """Return {task_type_guess, selected_skills, unclear, ticket_reason}."""
        text = _goal_text(goal)
        terms = [t for t in _tokens(text) if t not in _STOPWORDS]
        term_set = set(terms)

        bug_score = len(term_set & _BUGFIX_TERMS)
        feature_score = len(term_set & _FEATURE_TERMS)

        guess = "unknown"
        if bug_score > feature_score and bug_score >= 1:
            guess = "bugfix"
        elif feature_score > bug_score and feature_score >= 1:
            guess = "feature"

        unclear = guess == "unknown"
        ticket_reason = ""
        if unclear:
            if not text.strip() or not terms:
                ticket_reason = "empty or vague goal; no classifiable intent"
            elif bug_score and feature_score and bug_score == feature_score:
                ticket_reason = (
                    "goal mixes bugfix and feature signals; "
                    "a human must settle the task type and pass criteria"
                )
            else:
                ticket_reason = (
                    "no bugfix/feature signal in goal; "
                    "a human must supply task type and pass criteria"
                )

        # An explicit hint can settle type/criteria; it never invents them.
        hint_type = None
        hint_has_criteria = False
        if isinstance(success_criteria_hint, dict):
            hint_type = success_criteria_hint.get("task_type")
            criteria = success_criteria_hint.get("pass_criteria")
            hint_has_criteria = isinstance(criteria, list) and bool(criteria)
        elif isinstance(success_criteria_hint, (list, tuple)):
            hint_has_criteria = bool(success_criteria_hint)
        elif isinstance(success_criteria_hint, str) and success_criteria_hint.strip():
            hint_tokens = set(_tokens(success_criteria_hint))
            if hint_tokens & {"bugfix", "bug"}:
                hint_type = "bugfix"
            elif hint_tokens & {"feature"}:
                hint_type = "feature"
            hint_has_criteria = True

        if hint_type in REQUIRED_CRITERIA:
            guess = hint_type
            unclear = False
            ticket_reason = ""
        elif guess != "unknown" and hint_has_criteria:
            unclear = False
            ticket_reason = ""

        return {
            "task_type_guess": guess,
            "selected_skills": self._rank_skills(goal_terms=terms),
            "unclear": bool(unclear),
            "ticket_reason": ticket_reason,
        }


# ---------------------------------------------------------------------------
# Failure fingerprinting
# ---------------------------------------------------------------------------

_FINGERPRINT_TOKEN_ALIASES = (
    ("tool_not_found", ("tool_not_found", "tool not found", "unknown tool",
                        "no such tool", "tool_missing", "tool missing")),
    ("timeout", ("timeout", "timed out", "too_slow", "time_limit", "time limit")),
    ("wrong_file", ("wrong_file", "wrong file", "wrong_path", "wrong path")),
    ("wrong_skill", ("wrong_skill", "wrong skill", "missing skill",
                     "skill_missing", "skill_not_found", "no_skill")),
    ("out_of_order", ("out_of_order", "out of order", "wrong_order",
                      "wrong order", "sequence_error")),
    ("invalid_parameter", ("invalid_parameter", "invalid parameter",
                           "bad_parameter", "bad parameter",
                           "parameter_error", "invalid_argument")),
    ("missing_context", ("missing_context", "missing context",
                         "context_missing", "wrong_context", "wrong context")),
    ("judge_reject", ("judge_reject", "judge rejected", "judge_rejected")),
)


def fingerprint_failure(tool, error_text, result_summary) -> str:
    """Stable short fingerprint for a failure.

    Deterministic normalisation (lowercase; URLs, paths, quoted strings,
    hex runs, numbers and long opaque tokens replaced by placeholders;
    whitespace collapsed) then a 12-hex-char SHA-256 digest.  When a
    recognised failure token is present it prefixes the digest as
    ``"<token>:<digest>"`` so ``AdaptationLoop`` mapping applies directly
    to fingerprints produced here.  ``intel.fingerprint_error`` is reused
    for the digest when importable, else the local normaliser is used.
    """
    raw = " ".join(
        str(part or "") for part in (tool, error_text, result_summary)
    )
    lowered = raw.lower()

    token = ""
    for canonical, aliases in _FINGERPRINT_TOKEN_ALIASES:
        if any(alias in lowered for alias in aliases):
            token = canonical
            break

    normalized = lowered
    normalized = re.sub(r"\b[a-z][a-z0-9+.\-]*://\S+", "<path>", normalized)
    normalized = re.sub(r'"[^"\n]*"|\'[^\'\n]*\'|`[^`\n]*`', "<str>", normalized)
    normalized = re.sub(r"\b0x[0-9a-f]+\b", "<hex>", normalized)
    normalized = re.sub(
        r"(?<![\w~])(?:~)?(?:[\\/][\w.\-]+)+[\\/]?", "<path>", normalized
    )
    normalized = re.sub(r"\b[\w.\-]+(?:/[\w.\-]+)+\b", "<path>", normalized)
    normalized = re.sub(r"\b[\w.\-]+\.[a-z]{1,12}:\d+\b", "<path>", normalized)
    normalized = re.sub(r"\b[\w\-]+\.[a-z]{1,12}\b", "<path>", normalized)
    normalized = re.sub(r"\b[0-9a-f]{8,}\b", "<hex>", normalized)
    # Numbers including units glued to them ("30s", "512mb") so durations
    # and sizes do not split otherwise-identical failures.
    normalized = re.sub(r"\b\d[\d,]*(?:\.\d+)?[a-z%]*\b", "<num>", normalized)
    normalized = re.sub(r"\b[a-z0-9_\-]{16,}\b", "<long>", normalized)
    normalized = re.sub(r"\s+", " ", normalized).strip()

    digest = None
    try:  # reuse intel's normalising fingerprint when available
        from .intel import fingerprint_error as _intel_fingerprint
    except Exception:
        try:
            from harnessd.intel import fingerprint_error as _intel_fingerprint
        except Exception:
            _intel_fingerprint = None
    if _intel_fingerprint is not None:
        try:
            digest = _intel_fingerprint(normalized)["fingerprint"][:12]
        except Exception:
            digest = None
    if not digest:
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]

    return "%s:%s" % (token, digest) if token else digest


# ---------------------------------------------------------------------------
# Escalation computation (shared by loop method and module function)
# ---------------------------------------------------------------------------


def _attempt_fingerprint(attempt) -> str:
    if isinstance(attempt, dict):
        return str(attempt.get("fingerprint") or "")
    return str(attempt or "")


def _attempt_outcome(attempt) -> str:
    if isinstance(attempt, dict):
        return str(attempt.get("outcome") or "")
    return ""


def _state_get(state, *keys, default=None):
    for key in keys:
        if isinstance(state, dict) and state.get(key) is not None:
            return state[key]
    return default


def _compute_escalation(state) -> dict:
    if not isinstance(state, dict):
        return {"escalate": True, "reason": "unclear_criteria"}

    attempts = (
        state.get("attempts")
        or state.get("lineage")
        or state.get("records")
        or []
    )
    if not isinstance(attempts, list):
        attempts = list(attempts or [])

    budget = state.get("budget")
    if not isinstance(budget, dict):
        contract = state.get("contract")
        budget = contract.get("budget") if isinstance(contract, dict) else {}
    if not isinstance(budget, dict):
        budget = {}

    max_adaptations = _state_get(
        state, "max_adaptations", "adaptation_budget", default=None
    )
    if max_adaptations is None and isinstance(budget, dict):
        max_adaptations = budget.get("max_adaptations")
    if not _is_int_like(max_adaptations):
        max_adaptations = DEFAULT_MAX_ADAPTATIONS
    max_adaptations = int(max_adaptations)

    mutations_issued = _state_get(
        state,
        "mutations_issued",
        "adaptations_used",
        "adaptations",
        default=0,
    )
    if not _is_int_like(mutations_issued):
        mutations_issued = 0
    mutations_issued = int(mutations_issued)

    unclear = state.get("unclear")
    if unclear is None and isinstance(state.get("contract"), dict):
        unclear = _criteria_unclear(state["contract"])
    if unclear:
        return {"escalate": True, "reason": "unclear_criteria"}

    failed = [a for a in attempts if _attempt_outcome(a) != "pass"]

    if mutations_issued > 0 and mutations_issued >= max_adaptations:
        return {"escalate": True, "reason": "adaptations_exhausted"}
    if max_adaptations == 0 and failed:
        return {"escalate": True, "reason": "adaptations_exhausted"}

    fingerprint_counts = Counter(
        fp for fp in (_attempt_fingerprint(a) for a in failed) if fp
    )
    if fingerprint_counts and max(fingerprint_counts.values()) >= 2:
        return {"escalate": True, "reason": "repeated_fingerprint"}

    judge_streak = 0
    for attempt in reversed(attempts):
        if _attempt_outcome(attempt) == "judge_reject":
            judge_streak += 1
        else:
            break
    if judge_streak >= 2:
        return {"escalate": True, "reason": "judge_reject_streak"}

    totals = state.get("totals") or state.get("usage_totals") or {}
    if not isinstance(totals, dict):
        totals = {}

    def _total(*keys):
        for key in keys:
            if totals.get(key) is not None:
                return totals[key]
            if state.get(key) is not None:
                return state[key]
        return None

    checks = (
        ("steps", ("steps", "step_count", "total_steps", "steps_used"),
         budget.get("max_steps")),
        ("tokens", ("tokens", "token_count", "total_tokens", "tokens_used"),
         budget.get("max_tokens")),
        ("wall_s", ("wall_s", "wall_seconds", "total_wall_s", "wall_used"),
         budget.get("max_wall_s")),
    )
    for _label, keys, cap in checks:
        used = _total(*keys)
        if _is_number(used) and _is_number(cap) and cap > 0 and used >= cap:
            return {"escalate": True, "reason": "budget_exhausted"}

    return {"escalate": False, "reason": ""}


def should_escalate(state) -> dict:
    """Module-level escalation check for a loop or a plain state dict.

    Returns ``{"escalate": bool, "reason": str}``.  Escalation is an honest
    terminal (resumable by a human): adaptations exhausted, repeated
    fingerprint, judge-reject streak, budget exhausted, or unclear
    criteria.
    """
    if isinstance(state, AdaptationLoop):
        return state.should_escalate()
    return _compute_escalation(state)


# ---------------------------------------------------------------------------
# AdaptationLoop
# ---------------------------------------------------------------------------

_USAGE_ALIASES = {
    "steps": ("steps", "step_count", "n_steps", "total_steps"),
    "tokens": ("tokens", "token_count", "n_tokens", "total_tokens", "tokens_used"),
    "wall_s": ("wall_s", "wall_seconds", "elapsed_s", "wall_clock_s", "duration_s"),
}


def _extract_usage(usage=None, **kwargs) -> dict:
    sources = []
    if isinstance(usage, dict):
        sources.append(usage)
    if kwargs:
        sources.append(kwargs)
    extracted = {"steps": 0, "tokens": 0, "wall_s": 0.0}
    for canonical, aliases in _USAGE_ALIASES.items():
        for source in sources:
            for alias in aliases:
                value = source.get(alias)
                if _is_number(value) and value > 0:
                    extracted[canonical] = value
                    break
            if extracted[canonical]:
                break
    if isinstance(extracted["steps"], float) and extracted["steps"].is_integer():
        extracted["steps"] = int(extracted["steps"])
    if isinstance(extracted["tokens"], float) and extracted["tokens"].is_integer():
        extracted["tokens"] = int(extracted["tokens"])
    extracted["wall_s"] = float(extracted["wall_s"])
    return extracted


def _normalize_strategy(strategy):
    """Return ({dimension, value} normal form, {dimension: value} updates)."""
    updates = {}
    dimension = "tool"
    value = ""
    if isinstance(strategy, dict):
        for dim in DIMENSIONS:
            if strategy.get(dim) is not None:
                updates[dim] = str(strategy[dim])
        raw_dimension = strategy.get("dimension")
        if isinstance(raw_dimension, str) and raw_dimension.lower() in DIMENSIONS:
            dimension = raw_dimension.lower()
            raw_value = strategy.get("value")
            if raw_value is None:
                raw_value = strategy.get("to")
            if raw_value is None:
                raw_value = strategy.get(dimension)
            value = "" if raw_value is None else str(raw_value)
        elif updates:
            dimension = next(d for d in DIMENSIONS if d in updates)
            value = updates[dimension]
        else:
            raw_value = (
                strategy.get("value")
                or strategy.get("to")
                or strategy.get("name")
                or strategy.get("tool")
                or ""
            )
            value = str(raw_value)
    elif isinstance(strategy, str) and strategy.strip():
        text = strategy.strip()
        match = re.match(r"^([a-z_]+)\s*[:=]\s*(.+)$", text.lower())
        if match and match.group(1) in DIMENSIONS:
            dimension = match.group(1)
            value = match.group(2).strip()
        else:
            value = text
    elif strategy is None:
        value = ""
    else:
        value = str(strategy)
    updates[dimension] = value
    return {"dimension": dimension, "value": value}, updates


class AdaptationLoop:
    """Mahoraga ADAPT state machine over one frozen GoalContract.

    The contract is deep-copied at construction (frozen config is never
    mutated).  The plan is ledger-committed at construction, before any
    action.  ``ledger_sink`` is an injected ``sink(kind, summary, payload)``
    callback (may be None).
    """

    def __init__(self, contract, ledger_sink=None, max_adaptations=5):
        self.contract = copy.deepcopy(contract)
        self.ledger_sink = ledger_sink
        self._validation = validate_contract(self.contract)
        self._unclear = _criteria_unclear(self.contract)

        budget = {}
        if isinstance(self.contract, dict):
            raw_budget = self.contract.get("budget")
            if isinstance(raw_budget, dict):
                budget = raw_budget
        self._budget = copy.deepcopy(budget)

        caps = []
        if _is_int_like(budget.get("max_adaptations")):
            caps.append(int(budget["max_adaptations"]))
        if max_adaptations is not None and _is_int_like(max_adaptations):
            caps.append(int(max_adaptations))
        # The stricter (smaller) cap governs: contract budget nested in
        # the loop cap, per the governed-budget design.
        self.max_adaptations = max(0, min(caps)) if caps else DEFAULT_MAX_ADAPTATIONS

        self._attempts = []
        self._totals = {"steps": 0, "tokens": 0, "wall_s": 0.0}
        self._banned = set()
        self._issued = set()
        self._mutations_issued = 0
        self._current = {}

        goal = ""
        task_type = ""
        if isinstance(self.contract, dict):
            goal = str(self.contract.get("goal") or "")
            task_type = str(self.contract.get("task_type") or "")
        self._ledger(
            "adapt.plan_committed",
            "plan committed for goal %r (%s)" % (goal[:120], task_type or "unknown"),
            {
                "goal": goal,
                "task_type": task_type,
                "budget": copy.deepcopy(self._budget),
                "max_adaptations": self.max_adaptations,
                "contract_valid": bool(self._validation.get("valid")),
                "contract_errors": list(self._validation.get("errors") or []),
                "unclear_criteria": bool(self._unclear),
            },
        )

    # -- ledger ---------------------------------------------------------

    def _ledger(self, kind, summary, payload):
        sink = self.ledger_sink
        if not callable(sink):
            return
        try:
            sink(kind, str(summary), copy.deepcopy(payload))
        except Exception as _e:  # noqa: BLE001 - never break the loop, but be loud
            import sys as _sys
            print(f"[kyoudai] WARNING: adapt ledger sink failed: {_e!r}",
                  file=_sys.stderr)

    # -- attempts --------------------------------------------------------

    def record_attempt(self, strategy, fingerprint, outcome, usage=None, **kwargs):
        """Record one ACT+VERIFY outcome.  Returns the attempt record.

        ``outcome`` is one of pass/fail/judge_reject/error (anything else
        is honestly normalised to "error").  Usage may be passed as a dict
        (``usage={"steps":..,"tokens":..,"wall_s":..}``) or as keyword
        fields (``steps=``, ``tokens=``, ``wall_s=`` and aliases).
        """
        normalized, updates = _normalize_strategy(strategy)
        outcome_text = str(outcome or "").strip().lower()
        if outcome_text not in _OUTCOMES:
            outcome_text = "error"

        attempt_usage = _extract_usage(usage, **kwargs)
        for key in self._totals:
            self._totals[key] = self._totals[key] + attempt_usage[key]
        if isinstance(self._totals["steps"], float) and float(
            self._totals["steps"]
        ).is_integer():
            self._totals["steps"] = int(self._totals["steps"])
        if isinstance(self._totals["tokens"], float) and float(
            self._totals["tokens"]
        ).is_integer():
            self._totals["tokens"] = int(self._totals["tokens"])

        self._current.update(updates)
        self._banned.add((normalized["dimension"], normalized["value"]))

        attempt = {
            "seq": len(self._attempts) + 1,
            "strategy": dict(normalized),
            "dimension": normalized["dimension"],
            "value": normalized["value"],
            "fingerprint": str(fingerprint or ""),
            "outcome": outcome_text,
            "usage": dict(attempt_usage),
            "totals_after": dict(self._totals),
        }
        self._attempts.append(copy.deepcopy(attempt))
        self._ledger(
            "adapt.attempt",
            "attempt %d %s fingerprint=%s strategy=%s:%s"
            % (
                attempt["seq"],
                outcome_text,
                attempt["fingerprint"] or "-",
                normalized["dimension"],
                normalized["value"] or "-",
            ),
            copy.deepcopy(attempt),
        )
        return copy.deepcopy(attempt)

    # -- mutation --------------------------------------------------------

    def _exhausted(self) -> bool:
        return self._mutations_issued >= self.max_adaptations

    def next_mutation(self):
        """Propose exactly ONE dimension change, or None.

        Returns ``{"dimension", "from", "to", "reason"}`` chosen
        deterministically from the last failure fingerprint (see module
        docstring mapping), never repeating a banned/issued
        (dimension, value) pair.  Returns None when there is no failed
        attempt to adapt from, the last attempt passed, or the adaptation
        budget is exhausted.
        """
        if not self._attempts:
            return None
        last = self._attempts[-1]
        if last.get("outcome") == "pass":
            return None
        if self._exhausted():
            return None

        fingerprint_text = str(last.get("fingerprint") or "").lower()
        dimension = None
        reason = ""
        for tokens, dim, why in _FINGERPRINT_DIMENSION_MAP:
            if any(token in fingerprint_text for token in tokens):
                dimension = dim
                reason = why
                break
        if dimension is None:
            dimension = DIMENSIONS[(len(self._attempts) - 1) % len(DIMENSIONS)]
            reason = (
                "unclassified failure fingerprint; rotating to the "
                "%s dimension" % dimension
            )

        from_value = self._current.get(dimension)
        taken = set(self._banned) | set(self._issued)
        candidate = None
        for option in DIMENSION_CANDIDATES.get(dimension, []):
            if (dimension, option) not in taken and option != from_value:
                candidate = option
                break
        if candidate is None:
            counter = 1
            while candidate is None:
                generated = "%s_alt_%d" % (dimension, counter)
                if (dimension, generated) not in taken and generated != from_value:
                    candidate = generated
                counter += 1

        mutation = {
            "dimension": dimension,
            "from": from_value,
            "to": candidate,
            "reason": reason,
        }
        self._issued.add((dimension, candidate))
        self._mutations_issued += 1
        self._current[dimension] = candidate
        self._ledger(
            "adapt.mutation",
            "mutation %d: %s %r -> %r (%s)"
            % (self._mutations_issued, dimension, from_value, candidate, reason),
            {
                "mutation": dict(mutation),
                "fingerprint": last.get("fingerprint") or "",
                "adaptation": self._mutations_issued,
                "max_adaptations": self.max_adaptations,
            },
        )
        return dict(mutation)

    # -- escalation / lineage -------------------------------------------

    def state(self) -> dict:
        """Plain-dict snapshot suitable for the module ``should_escalate``."""
        return {
            "attempts": copy.deepcopy(self._attempts),
            "lineage": copy.deepcopy(self._attempts),
            "totals": dict(self._totals),
            "usage_totals": dict(self._totals),
            "budget": copy.deepcopy(self._budget),
            "contract": copy.deepcopy(self.contract)
            if isinstance(self.contract, dict)
            else None,
            "max_adaptations": self.max_adaptations,
            "mutations_issued": self._mutations_issued,
            "adaptations_used": self._mutations_issued,
            "banned": [list(pair) for pair in sorted(self._banned, key=str)],
            "unclear": bool(self._unclear),
            "last_outcome": self._attempts[-1]["outcome"] if self._attempts else None,
            "last_fingerprint": self._attempts[-1]["fingerprint"]
            if self._attempts
            else "",
        }

    def should_escalate(self, state=None) -> dict:
        """Escalation check for this loop, or for a supplied state dict."""
        if state is not None and state is not self:
            return should_escalate(state)
        return _compute_escalation(self.state())

    def lineage(self):
        """Ordered list of attempt records (for ledger/memory feeding)."""
        return copy.deepcopy(self._attempts)

    def ban_list(self):
        """Tried (dimension, value) strategy pairs, sorted deterministically."""
        return [list(pair) for pair in sorted(self._banned, key=str)]
