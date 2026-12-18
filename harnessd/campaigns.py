"""Production Campaign core: plan a large deliverable into verified slices.

A campaign is planned as an ordered ladder of slices, each slice exits only
when *caller-supplied* evidence shows every exit criterion passed.  The store
never self-certifies: ``record_evidence`` receives a ``passed`` bool from the
caller's judge/test callback and only flips a slice to ``"verified"`` when
the latest evidence for *every* criterion is a pass.

Canonical slice ladder for the open-world game effort (original work only --
these are generic production gates, not any third-party IP):

    S0 graybox   S1 district   S2 missions/AI
    S3 content   S4 online     S5 polish/cert-readiness

Persistence: ``<state_dir>/campaigns/<id>.json``, written atomically
(tempfile in the same directory + ``os.replace`` + fsync), mirroring
``harnessd.selfupdate``.  No in-memory cache: every operation reloads from
disk, so a second ``CampaignStore`` on the same directory sees prior state.

Ledger events are emitted through an injected ``ledger_sink(kind, summary,
payload)`` callback (same shape as ``harnessd.selfupdate``); sink failures
never break a campaign operation.  Emitted kinds are exactly
``campaign.created``, ``slice.verified`` and ``campaign.integrated``.
"""
import copy
import json
import os
import tempfile
import threading
import time
import uuid
from pathlib import Path

__all__ = [
    "SLICE_LADDER",
    "SLICE_TITLES",
    "SLICE_EXIT_CRITERIA",
    "DEFAULT_EXIT_CRITERIA",
    "SLICE_DEFAULT_CRITERIA",
    "DEFAULT_SLICE_CRITERIA",
    "CampaignError",
    "CampaignStore",
]

SLICE_LADDER = ["S0", "S1", "S2", "S3", "S4", "S5"]

SLICE_TITLES = {
    "S0": "graybox",
    "S1": "district",
    "S2": "missions/AI",
    "S3": "content",
    "S4": "online",
    "S5": "polish/cert-readiness",
}

# Per-slice default exit criteria: lists of criterion strings.  A slice is
# verified only when the latest evidence for every listed criterion passed.
SLICE_EXIT_CRITERIA = {
    "S0": ["buildable", "deterministic_seed_render", "budget_within_cap"],
    "S1": ["buildable", "deterministic_seed_render", "district_playable",
           "budget_within_cap"],
    "S2": ["buildable", "missions_playable", "ai_behaviors_verified",
           "deterministic_seed_render", "budget_within_cap"],
    "S3": ["buildable", "content_integrated", "deterministic_seed_render",
           "budget_within_cap"],
    "S4": ["buildable", "online_sync_verified", "deterministic_seed_render",
           "budget_within_cap"],
    "S5": ["buildable", "polish_pass_verified", "cert_readiness_checklist",
           "budget_within_cap"],
}

# Aliases for callers that reach for the defaults under another obvious name.
DEFAULT_EXIT_CRITERIA = SLICE_EXIT_CRITERIA
SLICE_DEFAULT_CRITERIA = SLICE_EXIT_CRITERIA
DEFAULT_SLICE_CRITERIA = SLICE_EXIT_CRITERIA


class CampaignError(ValueError):
    """Domain error for campaigns (unknown ids, order violations, ...).

    Subclasses ``ValueError`` so callers catching ``ValueError`` keep working.
    """


def _now_ms() -> int:
    return int(time.time() * 1000)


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
    """Return (obj, error_code).  Never raises."""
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


def _clean_criteria(raw) -> list:
    """Normalise a criteria spec to an ordered, de-duplicated list of str."""
    if isinstance(raw, str):
        raw = [raw]
    out = []
    for item in raw or []:
        name = str(item).strip()
        if name and name not in out:
            out.append(name)
    return out


def _default_criteria(slice_id) -> list:
    return list(SLICE_EXIT_CRITERIA.get(str(slice_id), []))


def _criteria_satisfied(slice_rec) -> bool:
    """True iff every criterion's *latest* evidence passed.

    A criterion with no evidence, or whose latest evidence is a failure, is
    not satisfied -- a later pass supersedes an earlier failure and vice
    versa.  A slice with no criteria can never be satisfied this way.
    """
    criteria = slice_rec.get("criteria") or []
    if not criteria:
        return False
    latest = {}
    for ev in slice_rec.get("evidence") or []:
        if isinstance(ev, dict):
            latest[ev.get("criterion")] = ev.get("passed") is True
    return all(latest.get(c) is True for c in criteria)


class CampaignStore:
    """File-backed store for Production Campaigns under ``state_dir``.

    Campaign record::

        {id, title, goal,
         slices: [{id, status: "pending|active|verified|blocked",
                   criteria: [...], evidence: [{criterion, evidence_ref,
                   passed, ts_ms}], workers: [task_id, ...],
                   worker_lanes: [{title, goal, task_id, status, error,
                   ts_ms}], verified_ms}],
         status: "planning|running|verifying|integrating|done|blocked|failed",
         budget: {max_tokens, spent_tokens}, created_ms, updated_ms}

    ``workers`` holds successful worker task ids only; per-lane spawn results
    (including failures, captured honestly rather than hidden) live in
    ``worker_lanes``.

    ``ledger_sink`` is an injected ``sink(kind, summary, payload)`` callback
    (or ``None``); it may also be assigned later via ``store.ledger_sink``.
    """

    def __init__(self, state_dir, ledger_sink=None):
        self.state_dir = Path(state_dir)
        self.base = self.state_dir / "campaigns"
        self.campaigns_dir = self.base
        self.base.mkdir(parents=True, exist_ok=True)
        self.ledger_sink = ledger_sink
        self.lock = threading.RLock()
        self._lock = self.lock

    # -- plumbing ---------------------------------------------------------

    def _emit(self, kind, summary, payload):
        sink = self.ledger_sink
        if not callable(sink):
            return
        try:
            sink(kind, str(summary), copy.deepcopy(payload))
        except Exception as _e:  # noqa: BLE001 - a broken sink must not break the store
            import sys as _sys
            print(f"[kyoudai] WARNING: campaign ledger sink failed: {_e!r}",
                  file=_sys.stderr)

    def _path(self, campaign_id) -> Path:
        name = Path(str(campaign_id or "")).name
        if name.lower().endswith(".json"):
            name = name[:-5]
        return self.base / ("%s.json" % name)

    def _load(self, campaign_id):
        """Load a campaign or raise CampaignError (not found / corrupt)."""
        campaign_id = str(campaign_id or "")
        if not campaign_id:
            raise CampaignError("campaign id is required")
        record, code = _read_json(self._path(campaign_id))
        if code == "NOT_FOUND":
            raise CampaignError("campaign %r not found" % campaign_id)
        if code is not None or record is None:
            raise CampaignError("campaign %r is corrupt" % campaign_id)
        return record

    def _save(self, campaign) -> None:
        campaign["updated_ms"] = _now_ms()
        _atomic_write_json(self._path(campaign["id"]), campaign)

    @staticmethod
    def _find_slice(campaign, slice_id):
        slice_id = str(slice_id)
        for idx, rec in enumerate(campaign.get("slices") or []):
            if str(rec.get("id")) == slice_id:
                return idx, rec
        raise CampaignError(
            "campaign %r has no slice %r" % (campaign.get("id"), slice_id))

    @staticmethod
    def _ensure_order(campaign, idx):
        """Raise unless every slice before ``idx`` is verified."""
        slices = campaign.get("slices") or []
        for prev in slices[:idx]:
            if prev.get("status") != "verified":
                raise CampaignError(
                    "cannot activate %r: previous slice %r is %r, not "
                    "verified (slice order is enforced)"
                    % (slices[idx].get("id"), prev.get("id"), prev.get("status")))

    def _activate_if_eligible(self, campaign, idx, slice_rec):
        """Pending/blocked -> active, provided all previous slices verified."""
        if slice_rec.get("status") in ("pending", "blocked"):
            self._ensure_order(campaign, idx)
            slice_rec["status"] = "active"
        if campaign.get("status") == "planning":
            campaign["status"] = "running"

    @staticmethod
    def _check_not_terminal(campaign):
        if campaign.get("status") in ("done", "failed"):
            raise CampaignError(
                "campaign %r is %r and cannot be modified"
                % (campaign.get("id"), campaign.get("status")))

    # -- creation / lookup ------------------------------------------------

    @staticmethod
    def _slice_specs(slices):
        """Normalise the ``slices`` argument to [(slice_id, criteria), ...].

        ``None`` -> the canonical ladder with default criteria.  A list of
        slice-id strings uses default criteria for known ladder slices.  A
        list of dicts may carry its own ``criteria``.  A dict maps slice id
        -> criteria list (or a dict with a ``criteria`` key).
        """
        if slices is None:
            return [(sid, _default_criteria(sid)) for sid in SLICE_LADDER]
        if isinstance(slices, dict):
            specs = []
            for sid, spec in slices.items():
                if isinstance(spec, dict):
                    criteria = spec.get("criteria")
                else:
                    criteria = spec
                if criteria is None:
                    criteria = _default_criteria(sid)
                specs.append((str(sid), _clean_criteria(criteria)))
            return specs
        specs = []
        for entry in slices:
            if isinstance(entry, str):
                specs.append((entry, _default_criteria(entry)))
            elif isinstance(entry, dict):
                sid = entry.get("id") or entry.get("slice_id")
                if not sid:
                    raise CampaignError("slice spec %r has no id" % (entry,))
                if "criteria" in entry and entry.get("criteria") is not None:
                    criteria = _clean_criteria(entry.get("criteria"))
                else:
                    criteria = _default_criteria(sid)
                specs.append((str(sid), criteria))
            else:
                raise CampaignError(
                    "slice specs must be slice ids or dicts, got %r" % (entry,))
        return specs

    def create(self, title, goal, slices=None, max_tokens=None, budget=None):
        """Create a campaign (default: canonical SLICE_LADDER).

        ``slices`` may be a list of slice ids, a list of
        ``{"id": ..., "criteria": [...]}`` dicts, or a dict mapping slice id
        to criteria.  ``max_tokens`` (or ``budget={"max_tokens": N}``) sets
        the token budget; omitted/0 means no cap.  Returns a deep copy.
        """
        title = str(title or "").strip()
        goal = str(goal or "").strip()
        if not title:
            raise CampaignError("campaign title is required")
        if not goal:
            raise CampaignError("campaign goal is required")
        specs = self._slice_specs(slices)
        if not specs:
            raise CampaignError("campaign requires at least one slice")
        ids = [sid for sid, _criteria in specs]
        if len(set(ids)) != len(ids):
            raise CampaignError("duplicate slice ids in %r" % (ids,))

        cap = 0
        if isinstance(budget, dict) and budget.get("max_tokens") is not None:
            cap = budget.get("max_tokens")
        if max_tokens is not None:
            cap = max_tokens
        try:
            cap = int(cap or 0)
        except (TypeError, ValueError):
            raise CampaignError("max_tokens must be an integer") from None
        if cap < 0:
            raise CampaignError("max_tokens must be >= 0")

        now = _now_ms()
        with self.lock:
            campaign_id = "cmp-%d-%s" % (now, uuid.uuid4().hex[:8])
            while self._path(campaign_id).exists():
                campaign_id = "cmp-%d-%s" % (now, uuid.uuid4().hex[:8])
            campaign = {
                "id": campaign_id,
                "title": title,
                "goal": goal,
                "slices": [
                    {
                        "id": sid,
                        "status": "pending",
                        "criteria": list(criteria),
                        "evidence": [],
                        "workers": [],
                        "worker_lanes": [],
                        "verified_ms": None,
                    }
                    for sid, criteria in specs
                ],
                "status": "planning",
                "budget": {"max_tokens": cap, "spent_tokens": 0},
                "created_ms": now,
                "updated_ms": now,
            }
            self._save(campaign)
            self._emit(
                "campaign.created",
                "campaign %s created: %s" % (campaign_id, title),
                {"campaign_id": campaign_id, "title": title, "goal": goal,
                 "slices": ids},
            )
            return copy.deepcopy(campaign)

    def get(self, campaign_id):
        """Campaign dict (deep copy), or None if missing.

        Corrupt files RAISE CampaignError — missing and corrupt must
        never be indistinguishable to the operator."""
        if not campaign_id:
            return None
        with self.lock:
            if not self._path(campaign_id).is_file():
                return None
            return copy.deepcopy(self._load(campaign_id))

    def list(self):
        """All campaigns, sorted by (created_ms, id).

        Corrupt files surface as {"id": ..., "corrupt": True} stubs
        instead of being silently skipped."""
        out = []
        with self.lock:
            if self.base.is_dir():
                for path in sorted(self.base.glob("*.json")):
                    record, code = _read_json(path)
                    if code is None and record is not None:
                        out.append(record)
                    else:
                        out.append({"id": path.stem, "corrupt": True})
        out.sort(key=lambda r: (r.get("created_ms") or 0, str(r.get("id") or "")))
        return copy.deepcopy(out)

    def list_campaigns(self):
        """Alias for :meth:`list`."""
        return self.list()

    # -- slice lifecycle --------------------------------------------------

    def activate_slice(self, campaign_id, slice_id):
        """Activate the next slice.  Order is enforced: every previous slice
        must be ``verified`` first, otherwise CampaignError is raised.
        Re-activating the already-active slice is an idempotent no-op."""
        with self.lock:
            campaign = self._load(campaign_id)
            self._check_not_terminal(campaign)
            idx, slice_rec = self._find_slice(campaign, slice_id)
            status = slice_rec.get("status")
            if status == "verified":
                raise CampaignError(
                    "slice %r of campaign %r is already verified"
                    % (slice_id, campaign.get("id")))
            if status == "active":
                return copy.deepcopy(campaign)
            self._ensure_order(campaign, idx)
            slice_rec["status"] = "active"
            if campaign.get("status") == "planning":
                campaign["status"] = "running"
            self._save(campaign)
            return copy.deepcopy(campaign)

    def record_evidence(self, campaign_id, slice_id, criterion,
                        evidence_ref, passed):
        """Append evidence for one criterion of a slice.

        ``passed`` is supplied by the caller's judge/test callback -- the
        store never self-certifies.  The slice becomes ``"verified"`` only
        when the latest evidence for *all* of its criteria passed; a later
        failing evidence for a criterion reverts a verified slice to
        ``"active"``.  Evidence on the next pending slice implicitly
        activates it (previous slices must still be verified).  Returns a
        deep copy of the campaign.
        """
        criterion = str(criterion or "").strip()
        with self.lock:
            campaign = self._load(campaign_id)
            self._check_not_terminal(campaign)
            idx, slice_rec = self._find_slice(campaign, slice_id)
            if criterion not in (slice_rec.get("criteria") or []):
                raise CampaignError(
                    "unknown criterion %r for slice %r; expected one of %r"
                    % (criterion, slice_rec.get("id"),
                       slice_rec.get("criteria") or []))
            if not isinstance(passed, bool):
                raise CampaignError(
                    "passed must be a bool, got %r" % (passed,))
            was_verified = slice_rec.get("status") == "verified"
            if not was_verified:
                self._activate_if_eligible(campaign, idx, slice_rec)

            now = _now_ms()
            slice_rec.setdefault("evidence", []).append({
                "criterion": criterion,
                "evidence_ref": str(evidence_ref),
                "passed": bool(passed),
                "ts_ms": now,
            })

            newly_verified = False
            if _criteria_satisfied(slice_rec):
                slice_rec["status"] = "verified"
                if not was_verified:
                    slice_rec["verified_ms"] = now
                    newly_verified = True
                elif slice_rec.get("verified_ms") is None:
                    slice_rec["verified_ms"] = now
            else:
                slice_rec["status"] = "active"
                slice_rec["verified_ms"] = None
                # Ladder invariant: downstream slices verified against
                # this one are no longer verified — revert them.
                for _later in (campaign.get("slices") or [])[idx + 1:]:
                    if _later.get("status") == "verified":
                        _later["status"] = "active" if _later.get("evidence") else "pending"
                        _later["verified_ms"] = None

            slices = campaign.get("slices") or []
            if all(s.get("status") == "verified" for s in slices):
                campaign["status"] = "verifying"
            elif campaign.get("status") in ("planning", "verifying"):
                campaign["status"] = "running"

            self._save(campaign)
            if newly_verified:
                self._emit(
                    "slice.verified",
                    "slice %s verified for campaign %s"
                    % (slice_rec.get("id"), campaign.get("id")),
                    {"campaign_id": campaign.get("id"),
                     "slice_id": slice_rec.get("id"),
                     "criterion": criterion,
                     "evidence_ref": str(evidence_ref),
                     "verified_ms": slice_rec.get("verified_ms")},
                )
            return copy.deepcopy(campaign)

    def spawn_workers(self, campaign_id, slice_id, lanes, spawn_fn):
        """Spawn one worker per lane via the injected ``spawn_fn(goal)``.

        ``lanes`` is a list of ``{"title": ..., "goal": ...}`` dicts (bare
        strings are treated as title=goal).  ``spawn_fn(goal) -> task_id`` is
        supplied by the integrator (e.g. kazoku wiring); this store only
        records the returned ids.  Per-lane failures are captured honestly in
        the slice's ``worker_lanes`` (``status="failed"`` with the error) and
        do not abort the remaining lanes; successful task ids are appended
        to the slice's ``workers``.  Returns a deep copy of the campaign.
        """
        if not callable(spawn_fn):
            raise CampaignError("spawn_fn(goal) -> task_id callback is required")
        if isinstance(lanes, (str, dict)):
            lanes = [lanes]
        with self.lock:
            campaign = self._load(campaign_id)
            self._check_not_terminal(campaign)
            _budget = campaign.get("budget") or {}
            _cap = _budget.get("max_tokens") or 0
            if _cap and int(_budget.get("spent_tokens") or 0) > int(_cap):
                raise CampaignError(
                    "campaign budget exceeded (%s > %s); refusing to spawn workers"
                    % (_budget.get("spent_tokens"), _cap))
            idx, slice_rec = self._find_slice(campaign, slice_id)
            if slice_rec.get("status") == "verified":
                raise CampaignError(
                    "cannot spawn workers for verified slice %r"
                    % (slice_rec.get("id"),))
            self._activate_if_eligible(campaign, idx, slice_rec)
            slice_rec.setdefault("workers", [])
            slice_rec.setdefault("worker_lanes", [])

            for lane in lanes or []:
                if isinstance(lane, str):
                    title, goal = lane, lane
                elif isinstance(lane, dict):
                    goal = str(lane.get("goal") or lane.get("prompt") or "")
                    title = str(lane.get("title") or lane.get("name")
                                or goal or "lane")
                else:
                    slice_rec["worker_lanes"].append({
                        "title": "lane",
                        "goal": "",
                        "task_id": None,
                        "status": "failed",
                        "error": "invalid lane spec: %r" % (lane,),
                        "ts_ms": _now_ms(),
                    })
                    continue

                entry = {
                    "title": title,
                    "goal": goal,
                    "task_id": None,
                    "status": "failed",
                    "error": None,
                    "ts_ms": _now_ms(),
                }
                if not goal:
                    entry["error"] = "lane goal is empty"
                else:
                    try:
                        task_id = spawn_fn(goal)
                    except Exception as exc:  # noqa: BLE001 - captured per-lane
                        entry["error"] = "%s: %s" % (type(exc).__name__, exc)
                    else:
                        if not isinstance(task_id, str) or not task_id.strip():
                            entry["error"] = (
                                "spawn_fn must return a non-empty str task_id, got %r"
                                % (task_id,))
                        else:
                            entry["task_id"] = task_id
                            entry["status"] = "spawned"
                            slice_rec["workers"].append(task_id)
                slice_rec["worker_lanes"].append(entry)

            self._save(campaign)
            return copy.deepcopy(campaign)

    def integrate(self, campaign_id, slices=None, subset=None):
        """Integrate verified slices and mark the campaign ``done``.

        By default every slice must be verified; an explicit subset may be
        given via ``slices=[...]`` (alias ``subset=[...]``) to integrate only
        those slices.  Otherwise CampaignError lists the unverified slices.
        Transitions through ``"integrating"`` to ``"done"`` (persisted), and
        emits ``campaign.integrated`` exactly once.
        """
        selected = subset if subset is not None else slices
        with self.lock:
            campaign = self._load(campaign_id)
            if campaign.get("status") == "done":
                return copy.deepcopy(campaign)
            if selected is None:
                ids = [str(s.get("id")) for s in campaign.get("slices") or []]
            else:
                ids = []
                for entry in selected:
                    if isinstance(entry, dict):
                        sid = entry.get("id") or entry.get("slice_id")
                        if not sid:
                            raise CampaignError(
                                "slice spec %r has no id" % (entry,))
                        ids.append(str(sid))
                    else:
                        ids.append(str(entry))
            if not ids:
                raise CampaignError(
                    "campaign %r has no slices to integrate"
                    % (campaign.get("id"),))

            unverified = []
            for sid in ids:
                _idx, slice_rec = self._find_slice(campaign, sid)
                if (slice_rec.get("status") != "verified"
                        or not _criteria_satisfied(slice_rec)):
                    unverified.append(sid)
            if unverified:
                raise CampaignError(
                    "cannot integrate campaign %r: unverified slices: %s"
                    % (campaign.get("id"), ", ".join(unverified)))
            # Ladder check: integrating a slice requires every predecessor
            # in the full ladder to be verified, even for subset integrates.
            _all = campaign.get("slices") or []
            for sid in ids:
                _i, _rec = self._find_slice(campaign, sid)
                for _pre in _all[:_i]:
                    if _pre.get("status") != "verified" or not _criteria_satisfied(_pre):
                        raise CampaignError(
                            "cannot integrate %r: predecessor slice %r is not verified"
                            % (sid, _pre.get("id")))

            campaign["status"] = "integrating"
            self._save(campaign)
            # Only a full-ladder integration terminalises the campaign;
            # a subset integrate leaves it running/verifying (M4).
            _all_verified = all(
                s.get("status") == "verified" and _criteria_satisfied(s)
                for s in _all)
            campaign["status"] = "done" if _all_verified else "verifying"
            self._save(campaign)
            self._emit(
                "campaign.integrated",
                "campaign %s integrated (slices: %s)"
                % (campaign.get("id"), ", ".join(ids)),
                {"campaign_id": campaign.get("id"), "slices": list(ids)},
            )
            return copy.deepcopy(campaign)

    # -- budget -----------------------------------------------------------

    def add_spend(self, campaign_id, tokens):
        """Accumulate ``tokens`` into the campaign's spent budget."""
        if isinstance(tokens, bool) or not isinstance(tokens, int):
            raise CampaignError("tokens must be an integer (bool/float rejected)")
        amount = tokens
        if amount < 0:
            raise CampaignError("tokens must be >= 0")
        with self.lock:
            campaign = self._load(campaign_id)
            self._check_not_terminal(campaign)
            budget = campaign.setdefault("budget", {})
            budget["spent_tokens"] = int(budget.get("spent_tokens") or 0) + amount
            budget.setdefault("max_tokens", 0)
            self._save(campaign)
            return copy.deepcopy(campaign)

    def budget_exceeded(self, campaign_id) -> bool:
        """True iff a capped campaign has spent more than ``max_tokens``.

        ``max_tokens`` of 0/None means uncapped (never exceeded).
        """
        with self.lock:
            campaign = self._load(campaign_id)
        budget = campaign.get("budget") or {}
        cap = budget.get("max_tokens") or 0
        if not cap:
            return False
        try:
            return int(budget.get("spent_tokens") or 0) > int(cap)
        except (TypeError, ValueError):
            raise CampaignError("corrupt budget values in campaign record") from None
