"""Ledger-only analytics: measured numbers, or honest zeros + unavailable.

Pure functions over entry dicts shaped like kernel ledger entries::

    {"kind": str, "ts_ms": int, "payload": dict, "model": str|None,
     "summary": str, "task_id": str|None}

Every section degrades the same way when its source entries are absent:
counts are 0 and the section carries ``"unavailable": True``. Nothing is
interpolated or fabricated -- e.g. token totals come only from
``model.usage`` entries (payload ``tokens``, falling back to
``payload.usage.total_tokens``), so on a kernel without those entries
tokens report unavailable rather than a made-up number.

Section semantics (precise):

- tokens: entries with kind ``model.usage`` and a numeric token value.
  ``by_model`` keys on payload ``model``, then entry ``model``, then
  ``"unknown"``; sorted by model name.
- latency: numeric ``latency_ms`` found in an entry's payload -- top level
  (``payload["latency_ms"]``) plus one level of nesting (each dict value's
  ``latency_ms``). None/non-numeric/negative values are excluded (and not
  counted in ``n``). If a payload yields nothing, a top-level
  ``entry["latency_ms"]`` (step-table-shaped dicts) is used instead.
  Percentiles are nearest-rank (see :func:`percentile`).
- failures: entries of kind ``task.failed``; kind ``tool.result`` with
  ``payload["status"] == "error"``; and ``pilot.turn`` parse errors (the
  kernel only ever emits ``pilot.turn`` for parse failures, so every such
  entry counts unless its payload status says ok/success/done).
  ``by_error_class`` keys on payload ``error_class``/``category`` (entry
  level likewise, then one level of nesting), then a dict/short-string
  payload ``error``, else a kind-derived class, so classes always sum to
  ``total_failures``. ``clusters`` groups by normalized summary
  (see :func:`_normalize_summary`).
- tasks: distinct task_ids. ``created`` from ``task.created``. Terminal
  states come from ``task.done``/``task.failed`` entries, distinguished by
  ``payload["status"]``: ``awaiting_gate`` -> awaiting_gate, ``paused``
  -> paused (the kernel emits paused budget-stop finishes as
  ``task.failed`` with status ``paused``), otherwise ``task.done`` ->
  done and ``task.failed`` -> failed. Entries without a task_id count
  once each (they cannot be proven identical).
- judge: ``judge.verdict`` entries by payload ``verdict``
  (accept/accepted -> accept, reject/rejected -> reject, skipped/skip ->
  skipped, error/unavailable -> error; falling back to a leading
  ``"<verdict>:"`` summary token), plus ``judge.unavailable`` -> error.
- window: min/max ``ts_ms`` over entries; ``to_ms`` is ``now_ms`` when the
  caller supplies it, else the max entry ts. Unknown bounds are None and
  ``span_ms`` is 0 when either bound is unknown.

Stdlib only. All dict orderings are deterministic (sorted keys where a
mapping is keyed by data, (-count, fingerprint) for clusters).
"""
import math
import re

__all__ = ["summarize", "failure_clusters", "percentile", "nearest_rank_percentile"]


# ---------------------------------------------------------------- helpers

def _is_number(v):
    if isinstance(v, bool):
        return False
    if isinstance(v, (int, float)):
        return math.isfinite(v)
    if isinstance(v, str):
        s = v.strip()
        if not s:
            return False
        try:
            float(s)
            return True
        except ValueError:
            return False
    return False


def _number(v):
    """Numeric value of v (int/float, or a numeric string), else None."""
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return v if math.isfinite(v) else None
    if isinstance(v, str):
        s = v.strip()
        if not s:
            return None
        try:
            return int(s)
        except ValueError:
            try:
                f = float(s)
            except ValueError:
                return None
            return f if math.isfinite(f) else None
    return None


def _payload(entry):
    p = entry.get("payload")
    return p if isinstance(p, dict) else {}


def _clean_entries(entries):
    if entries is None:
        return []
    return [e for e in entries if isinstance(e, dict)]


def percentile(values, pct):
    """Nearest-rank percentile of numeric values.

    Sort ascending; rank = ceil(pct/100 * n), clamped to [1, n]; the
    result is the element at that 1-based rank. So p0 -> minimum,
    p50 of [10,20,30,40] -> 20 (rank 2), p95/p100 -> maximum.
    Non-numeric/None values are ignored; empty input returns 0
    (the module-wide honest-zero degradation for absent data).
    """
    if not (0 <= pct <= 100):
        raise ValueError("pct must be within [0, 100]")
    vals = sorted(v for v in (_number(x) for x in values) if v is not None)
    if not vals:
        return 0
    rank = math.ceil(pct / 100 * len(vals))
    rank = max(1, min(rank, len(vals)))
    return vals[rank - 1]


nearest_rank_percentile = percentile


# ------------------------------------------------------------------ tokens

def _token_value(entry):
    p = _payload(entry)
    v = _number(p.get("tokens"))
    if v is not None:
        return int(v)
    usage = p.get("usage")
    if isinstance(usage, dict):
        v = _number(usage.get("total_tokens"))
        if v is not None:
            return int(v)
    return None


def _tokens_section(items):
    by_model = {}
    total = 0
    count = 0
    for e in items:
        if e.get("kind") != "model.usage":
            continue
        tok = _token_value(e)
        if tok is None:
            continue
        p = _payload(e)
        model = p.get("model") or e.get("model") or "unknown"
        model = str(model)
        by_model[model] = by_model.get(model, 0) + tok
        total += tok
        count += 1
    return {
        "total": total,
        "by_model": {k: by_model[k] for k in sorted(by_model)},
        "entries_count": count,
        "unavailable": count == 0,
    }


# ----------------------------------------------------------------- latency

def _latency_values(entry):
    p = _payload(entry)
    v = _number(p.get("latency_ms"))
    if v is not None and v >= 0:
        return [v]
    for sub in p.values():  # one level of nesting
        if isinstance(sub, dict):
            v = _number(sub.get("latency_ms"))
            if v is not None and v >= 0:
                return [v]
    v = _number(entry.get("latency_ms"))
    if v is not None and v >= 0:
        return [v]
    return []


def _latency_section(items):
    vals = []
    for e in items:
        vals.extend(_latency_values(e))
    if not vals:
        return {"n": 0, "p50_ms": 0, "p95_ms": 0, "max_ms": 0, "unavailable": True}
    return {
        "n": len(vals),
        "p50_ms": percentile(vals, 50),
        "p95_ms": percentile(vals, 95),
        "max_ms": max(vals),
        "unavailable": False,
    }


# ---------------------------------------------------------------- failures

_PATH_WIN = re.compile(r"[a-z]:\\[^\s\"']*")
_PATH_URL = re.compile(r"https?://\S+")
_PATH_UNIX = re.compile(r"(?:~)?(?:/[\w.\-]+)+(?:/[\w.\-]*)?")
_PATH_REL = re.compile(r"\b(?:[\w.\-]+/)+[\w.\-]*")
_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")
_LONG_HEX = re.compile(r"\b[0-9a-f]{12,}\b")
_DASH_ID = re.compile(r"\b[a-z][a-z0-9_]*-\d[\w\-]*\b")
_NUMBER = re.compile(r"\d+(?:\.\d+)?")


def _normalize_summary(summary):
    """Fingerprint form of a summary: lowercased, with paths, ids and
    numbers collapsed to placeholders (<path>/<id>/<n>) and whitespace
    normalized -- so 'failed at /tmp/a.py line 42' and 'failed at
    /var/b.py line 99' fingerprint identically."""
    t = str(summary or "").lower()
    t = _PATH_URL.sub("<path>", t)
    t = _PATH_WIN.sub("<path>", t)
    t = _PATH_UNIX.sub("<path>", t)
    t = _PATH_REL.sub("<path>", t)
    t = _UUID.sub("<id>", t)
    t = _LONG_HEX.sub("<id>", t)
    t = _DASH_ID.sub("<id>", t)
    t = _NUMBER.sub("<n>", t)
    t = re.sub(r"\s+", " ", t).strip(" .:-")
    return t


def _is_failure(entry):
    kind = entry.get("kind")
    p = _payload(entry)
    if kind == "task.failed":
        # User cancellations are not failures.
        return str(p.get("status") or "").lower() != "cancelled"
    if kind == "tool.result":
        return str(p.get("status") or "").lower() == "error"
    if kind == "pilot.turn":
        # Kernel emits pilot.turn only on parse error (see pilot loop);
        # count it unless the payload affirmatively says it was fine.
        status = str(p.get("status") or "").lower()
        return status not in ("ok", "success", "done")
    return False


def _error_class(entry):
    p = _payload(entry)
    kind = entry.get("kind")
    for src in (p, entry):
        for key in ("error_class", "category"):
            v = src.get(key)
            if v is not None and str(v) != "":
                return str(v)
    for sub in list(p.values()) + [entry]:  # one level of nesting
        if isinstance(sub, dict):
            for key in ("error_class", "category"):
                v = sub.get(key)
                if v is not None and str(v) != "":
                    return str(v)
    err = p.get("error")
    if isinstance(err, dict):
        for key in ("error_class", "class", "category", "code", "type"):
            v = err.get(key)
            if v is not None and str(v) != "":
                return str(v)
    elif isinstance(err, str) and err.strip() and len(err.strip()) <= 64:
        return err.strip()
    return {
        "task.failed": "task_failed",
        "tool.result": "tool_error",
        "pilot.turn": "parse_error",
    }.get(kind, "error")


def _failure_entries(items):
    return [e for e in items if _is_failure(e)]


def failure_clusters(entries, limit=10):
    """Group failure entries by normalized summary.

    Returns [{fingerprint, count, sample}] sorted by (-count,
    fingerprint); ``sample`` is the first original summary seen in the
    group. ``limit=None`` means no limit.
    """
    groups = {}
    for e in _failure_entries(_clean_entries(entries)):
        summary = str(e.get("summary") or "")
        fp = _normalize_summary(summary)
        g = groups.get(fp)
        if g is None:
            groups[fp] = {"fingerprint": fp, "count": 1, "sample": summary}
        else:
            g["count"] += 1
    clusters = sorted(groups.values(), key=lambda c: (-c["count"], c["fingerprint"]))
    if limit is None:
        return clusters
    return clusters[:max(0, int(limit))]


def _failures_section(items):
    fails = _failure_entries(items)
    by_class = {}
    for e in fails:
        cls = _error_class(e)
        by_class[cls] = by_class.get(cls, 0) + 1
    return {
        "total_failures": len(fails),
        "by_error_class": {k: by_class[k] for k in sorted(by_class)},
        "clusters": failure_clusters(items),
        "unavailable": len(fails) == 0,
    }


# -------------------------------------------------------------------- tasks

def _tasks_section(items):
    created = set()
    terminal = {}  # identity -> (ts_ms, idx, bucket), latest wins
    for idx, e in enumerate(items):
        kind = e.get("kind")
        tid = e.get("task_id")
        identity = str(tid) if tid is not None and str(tid) != "" else f"__anon_{idx}"
        p = _payload(e)
        status = str(p.get("status") or "").lower()
        if kind == "task.created":
            created.add(identity)
        elif kind == "task.done" or kind == "task.failed" or kind in ("task.paused", "task.awaiting_gate"):
            # One terminal bucket per task: the LATEST terminal entry wins
            # (dual-terminal entries don't double-count).
            if status == "cancelled":
                bucket = "cancelled"
            elif status == "awaiting_gate" or kind == "task.awaiting_gate":
                bucket = "awaiting"
            elif status == "paused" or kind == "task.paused":
                bucket = "paused"
            elif kind == "task.done":
                bucket = "done"
            else:
                bucket = "failed"
            _ts = e.get("ts_ms") or 0
            _prev = terminal.get(identity)
            if _prev is None or (_ts, idx) >= (_prev[0], _prev[1]):
                terminal[identity] = (_ts, idx, bucket)
    done = {i for i, (_t, _x, b) in terminal.items() if b == "done"}
    awaiting = {i for i, (_t, _x, b) in terminal.items() if b == "awaiting"}
    failed = {i for i, (_t, _x, b) in terminal.items() if b == "failed"}
    paused = {i for i, (_t, _x, b) in terminal.items() if b == "paused"}
    cancelled = {i for i, (_t, _x, b) in terminal.items() if b == "cancelled"}
    present = bool(created or terminal)
    return {
        "created": len(created),
        "done": len(done),
        "awaiting_gate": len(awaiting),
        "failed": len(failed),
        "paused": len(paused),
        "cancelled": len(cancelled),
        "unavailable": not present,
    }


# -------------------------------------------------------------------- judge

_VERDICTS = {
    "accept": "accept", "accepted": "accept", "approve": "accept", "approved": "accept",
    "reject": "reject", "rejected": "reject",
    "skipped": "skipped", "skip": "skipped",
    "error": "error", "unavailable": "error",
}


def _judge_section(items):
    counts = {"accept": 0, "reject": 0, "skipped": 0, "error": 0}
    seen = False
    for e in items:
        kind = e.get("kind")
        if kind == "judge.unavailable":
            seen = True
            counts["error"] += 1
        elif kind == "judge.verdict":
            seen = True
            p = _payload(e)
            v = str(p.get("verdict") or "").strip().lower()
            if v not in _VERDICTS:
                head = re.split(r"[:\s]", str(e.get("summary") or "").strip().lower(), maxsplit=1)[0]
                v = head
            mapped = _VERDICTS.get(v)
            if mapped is not None:
                counts[mapped] += 1
    return {**counts, "unavailable": not seen}


# ------------------------------------------------------------------- window

def _window_section(items, now_ms):
    stamps = []
    for e in items:
        v = _number(e.get("ts_ms"))
        if v is not None:
            stamps.append(int(v))
    from_ms = min(stamps) if stamps else None
    if now_ms is not None:
        nv = _number(now_ms)
        to_ms = int(nv) if nv is not None else None
    else:
        to_ms = max(stamps) if stamps else None
    span = (to_ms - from_ms) if (from_ms is not None and to_ms is not None) else 0
    return {"from_ms": from_ms, "to_ms": to_ms, "span_ms": span}


# ---------------------------------------------------------------- summarize

def summarize(entries, now_ms=None):
    """Summarize ledger entries (see module docstring for exact semantics).

    Absent source data yields zeros plus ``"unavailable": True`` in that
    section -- never invented numbers.
    """
    items = _clean_entries(entries)
    return {
        "tokens": _tokens_section(items),
        "latency": _latency_section(items),
        "failures": _failures_section(items),
        "tasks": _tasks_section(items),
        "judge": _judge_section(items),
        "window": _window_section(items, now_ms),
    }
