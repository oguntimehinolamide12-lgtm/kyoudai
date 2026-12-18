"""Pilot interface: one seam between kernel and model providers.
Pilot.turn(ctx) -> {"tool": ..., "args": {...}} | {"tool": "final", ...}
FakePilot lives in tests only — production defaults are always real.
"""
import json

from .gateway import GatewayError
from .prompt import (ProtocolError, extract_action, native_tool_definitions,
                     render_native_system_prompt, render_system_prompt,
                     sanitize_native_name)
from .prompt import _validate as _validate_action


def parse_fake_script_json(raw):
    obj = json.loads(raw)
    if not isinstance(obj, list):
        raise ValueError("fake_script must be a JSON list of actions")
    return obj


class PilotContext:
    def __init__(self, goal, history, config):
        self.goal = goal
        self.history = history  # list of {role, content}
        self.config = config


class TagflowPilot:
    name = "tagflow"
    MAX_CHAIN = 5  # primary + up to 4 fallbacks per turn (breakers make repeats cheap)

    def __init__(self, gateway, model="tagflow-code-flash-1", fallback="tagflow-chat-27b",
                 fallbacks=None, native_enabled=False, race_lanes=0):
        self.gateway = gateway
        self.native_enabled = bool(native_enabled)
        # Speculative racing (opt-in via models.race_lanes): run the
        # top-N chain lanes concurrently, first parseable reply wins.
        # Trades duplicate free-quota spend on losing lanes for wall
        # time in degraded windows (primary hangs 45s, fallback 6s).
        # Loser HTTP calls cannot be cancelled; threads are abandoned.
        self.race_lanes = int(race_lanes or 0)
        self.model = model
        self.fallbacks = list(fallbacks) if fallbacks else ([fallback] if fallback else [])
        self.fallback = self.fallbacks[0] if self.fallbacks else fallback
        # Sticky lane: last model that answered moves to the front of the
        # chain, so turns stop paying the empty-lane tax (~7s per dead
        # lane) once a working lane is known.
        self._sticky = None

    _NATIVE_TTL_S = 600  # probe verdicts expire: transient failures and
    # provider changes must not pin a lane forever (routes change too;
    # gateway.set_routes clears the cache outright).

    def _native_cache_get(self, model):
        try:
            cache = getattr(self.gateway, "_native_cache", None)
            if cache is None:
                return None
            entry = cache.get(model)
        except Exception:  # noqa: BLE001
            return None
        if entry is None:
            return None
        if isinstance(entry, tuple):  # (supported, ts_ms_s)
            import time as _t
            if _t.time() - float(entry[1]) > self._NATIVE_TTL_S:
                return None
            return bool(entry[0])
        return bool(entry)  # legacy plain bool (tests/mocks)

    def _native_supported(self, model, timeout=15):
        """Probe-cached native tool-calling support per (gateway, model).
        Probe is deadline-budgeted by the caller (timeout seconds)."""
        if not self.native_enabled:
            return False
        if not hasattr(self.gateway, "native_tools_probe") \
                or not hasattr(self.gateway, "chat_native"):
            return False
        hit = self._native_cache_get(model)
        if hit is not None:
            return hit
        import time as _t
        try:
            cache = getattr(self.gateway, "_native_cache", None)
            if cache is None:
                self.gateway._native_cache = cache = {}
        except Exception:  # noqa: BLE001
            return False
        try:
            try:
                res = self.gateway.native_tools_probe(model, timeout=timeout)
            except TypeError:  # mock gateways without timeout kwarg
                res = self.gateway.native_tools_probe(model)
            supported = bool(res.get("supported")) if isinstance(res, dict) else bool(res)
        except Exception:  # noqa: BLE001
            supported = False
        try:
            cache[model] = (supported, _t.time())
        except Exception:  # noqa: BLE001
            pass
        return supported

    def _native_evict(self, model):
        """Real native call failed after a good probe (or vice versa):
        stop trying native on this lane until the TTL re-probe."""
        import time as _t
        try:
            cache = getattr(self.gateway, "_native_cache", None)
            if isinstance(cache, dict):
                cache[model] = (False, _t.time())
        except Exception:  # noqa: BLE001
            pass

    def _turn_raced(self, ctx, cands):
        """Speculative race over single-lane pilots. First success wins;
        all-fail raises the last lane error with full attempt accounting."""
        import threading as _threading
        import time as _time2
        results = {}
        done = _threading.Condition()

        def _run(cand):
            # fallback=None matters: fallbacks=[] is falsy and the
            # constructor would substitute its default fallback model,
            # silently trying an unchained lane (caught by test).
            pilot = TagflowPilot(self.gateway, model=cand, fallback=None,
                                 fallbacks=[],
                                 native_enabled=self.native_enabled)
            try:
                action = pilot.turn(ctx)
                with done:
                    results[cand] = ("ok", action)
                    done.notify_all()
            except Exception as e:  # noqa: BLE001 - lane failure is data
                with done:
                    results[cand] = ("err", e)
                    done.notify_all()

        for cand in cands:
            _threading.Thread(target=_run, args=(cand,), daemon=True).start()
        deadline = _time2.time() + 150
        with done:
            while True:
                for cand in cands:
                    hit = results.get(cand)
                    if hit and hit[0] == "ok":
                        action = hit[1]
                        self._sticky = cand
                        action["_raced"] = True
                        action["_model"] = cand
                        if not action.get("_attempts"):
                            action["_attempts"] = []
                        return action
                if len(results) >= len(cands):
                    break
                remaining = deadline - _time2.time()
                if remaining <= 0:
                    break
                done.wait(timeout=min(remaining, 5.0))
        # All lanes failed (or timed out): raise with accounting.
        last_err = None
        all_attempts = []
        for cand in cands:
            hit = results.get(cand)
            if hit and hit[0] == "err":
                last_err = hit[1]
                all_attempts.extend(getattr(hit[1], "attempts", None)
                                    or getattr(hit[1], "_attempts", None) or [])
        if last_err is None:
            last_err = GatewayError("PROVIDER_ERROR", "raced lanes timed out")
        if not isinstance(last_err, GatewayError):
            last_err = GatewayError("BAD_RESPONSE",
                                    f"{type(last_err).__name__}: {last_err}")
        try:
            last_err.attempted = ", ".join(cands)
            last_err.model = cands[-1]
            last_err.attempts = all_attempts
            last_err._attempts = all_attempts
            if not hasattr(last_err, "usage") or last_err.usage is None:
                last_err.usage = {}
            last_err._usage = dict(getattr(last_err, "usage", {}) or {})
            last_err._model = cands[-1]
        except Exception:  # noqa: BLE001
            pass
        raise last_err

    def turn(self, ctx):
        cfg = ctx.config or {}
        messages = [{"role": "system", "content": render_system_prompt(ctx.goal, cfg.get("_mcp_tools"))}]
        messages.extend(ctx.history)
        native_messages = None
        native_tools = None
        native_rev = {}  # sanitized wire name -> original tool name
        if self.native_enabled:
            native_messages = [{"role": "system",
                                "content": render_native_system_prompt(ctx.goal)}]
            native_messages.extend(ctx.history)
            native_tools = native_tool_definitions(extra_tools=cfg.get("_mcp_tools"))
            for _t in (cfg.get("_mcp_tools") or []):
                _orig = _t.get("tool", "")
                if _orig:
                    native_rev[sanitize_native_name(_orig)] = _orig
        used = self.model
        pcfg = cfg.get("privacy", {}) or {}
        privacy_on = bool(cfg.get("_privacy") or pcfg.get("enabled"))
        allowed = []
        if privacy_on:
            allowed = pcfg.get("allowed_models") or []
            if not allowed:
                raise GatewayError("PRIVACY_NO_MODELS",
                                   "privacy mode with empty allowed_models; refusing to call any model")
            if used not in allowed:
                used = allowed[0]
        # Walk the configured chain on provider failures (empty content,
        # breaker open, HTTP errors): some upstream lanes intermittently
        # return empty replies for a given prompt shape, and the next
        # model in the catalog usually answers. Privacy restricts the chain.
        chain = []
        head = [self._sticky, used] if self._sticky else [used]
        for cand in head + list(self.fallbacks):
            if cand and cand not in chain:
                chain.append(cand)
        if privacy_on:
            chain = [c for c in chain if c in allowed]
            if not chain:
                raise GatewayError("PRIVACY_NO_MODELS",
                                   "privacy mode: no chain model in allowed_models")
        _race_err = None
        if self.race_lanes >= 2 and len(chain) >= 2:
            try:
                return self._turn_raced(ctx, chain[:self.race_lanes])
            except GatewayError as _re:
                # Both raced lanes failed: fall through to the REST of
                # the chain sequentially instead of failing the turn.
                _race_err = _re
                chain = chain[self.race_lanes:]
        # Walk the WHOLE chain, but count only real attempts toward
        # MAX_CHAIN: breaker-open lanes fail instantly and must not
        # exhaust the budget before a healthy lane is reached (bench:
        # top-5 lanes breaker-open -> instant pause with 26 healthy
        # models untried). Per-turn wall deadline bounds the walk.
        import time as _time
        _deadline = _time.time() + 150
        text = usage = None
        last_err = _race_err
        attempted = []
        attempts = 0

        def _route_of(_m):
            try:
                return self.gateway._route_for(_m)[0]
            except Exception:  # noqa: BLE001
                return ""

        def _merge_into(dst, src):
            for _k, _v in (src or {}).items():
                if isinstance(_v, (int, float)) and not isinstance(_v, bool):
                    dst[_k] = dst.get(_k, 0) + _v
                elif _k not in dst:
                    dst[_k] = _v
            return dst

        merged_usage = {}   # billed spend across ALL lanes this turn (H4)
        usage_by_model = {}
        attempt_log = []    # per-lane attempts for kernel routing ledger (G7)
        _transient_streak = 0  # consecutive throttle-class lane failures

        def _is_transient(_e):
            return getattr(_e, "code", None) in {
                "RATE_LIMITED", "PROVIDER_ERROR", "PROVIDER_UNREACHABLE",
                "HTTP_408", "HTTP_409", "HTTP_425", "HTTP_429"}
        # Effort picker -> per-turn completion budget (real effect;
        # previously effort only tweaked max_steps, now removed).
        _effort_mt = {"low": 1024, "medium": 2048, "high": 4096,
                      "max": 8192}.get(str(cfg.get("_effort") or "high").lower(), 4096)
        try:
            import inspect as _inspect
            _params = _inspect.signature(self.gateway.chat).parameters
            _accepts_timeout = ("timeout" in _params or any(
                p.kind == p.VAR_KEYWORD for p in _params.values()))
            _accepts_mt = ("max_tokens" in _params or any(
                p.kind == p.VAR_KEYWORD for p in _params.values()))
        except Exception:  # noqa: BLE001
            _accepts_timeout = False
            _accepts_mt = False
        try:
            import inspect as _inspect2
            _nparams = _inspect2.signature(self.gateway.chat_native).parameters
            _native_mt_ok = ("max_tokens" in _nparams or any(
                p.kind == p.VAR_KEYWORD for p in _nparams.values()))
        except Exception:  # noqa: BLE001
            _native_mt_ok = False
        for cand in chain:
            if attempts >= self.MAX_CHAIN or _time.time() > _deadline:
                break
            # Back off between lanes after throttle-class failures
            # (409/429/5xx on the shared single-account upstream):
            # walking straight into the next model re-hammers the same
            # throttled account. Policy lives on the gateway
            # (retry_backoff_s); gateways without one skip the pause.
            if _transient_streak:
                _policy = getattr(self.gateway, "retry_backoff_s", ()) or ()
                if _policy:
                    _delay = float(_policy[min(_transient_streak - 1,
                                                len(_policy) - 1)])
                    _spare = _deadline - _time.time() - 10.0
                    if _delay > 0 and _spare > 0:
                        _time.sleep(min(_delay, _spare))
            # Per-lane timeout = min(per-model timeout, remaining deadline)
            # so one lane cannot burn the whole turn budget (H3).
            _remaining = max(5.0, _deadline - _time.time())
            # Measured DeepAI p90 latency is ~24s (max 145s): a 45s lane
            # cap aborts replies that would have landed. 120s matches the
            # gateway/config default; the 150s turn deadline still bounds
            # the whole walk.
            _per_model = 120.0
            try:
                _timeouts = getattr(self.gateway, "timeouts", {}) or {}
                _per_model = float(_timeouts.get(cand, 120) or 120)
            except Exception:  # noqa: BLE001
                _per_model = 120.0
            _lane_timeout = min(_per_model, _remaining)
            # Native tool-calling lane (probe-verified per model): structured
            # args eliminate the parse-failure class on capable lanes.
            _nat0 = _time.time()  # before probe: probe latency is billed to this lane's attempt
            _native_ok = native_tools is not None and _time.time() < _deadline \
                and self._native_supported(cand, timeout=max(5.0, min(15.0, _remaining)))
            if _native_ok:
                _native_failed = False
                _msg = _nusage = None
                try:
                    _nkw = {"timeout": _lane_timeout}
                    if _native_mt_ok:
                        _nkw["max_tokens"] = _effort_mt
                    _msg, _nusage = self.gateway.chat_native(
                        cand, native_messages, native_tools, **_nkw)
                except GatewayError as e:
                    _native_failed = True
                    last_err = e
                    attempted.append(cand)
                    _fu = getattr(e, "usage", None) or {}
                    _merge_into(merged_usage, _fu)
                    attempt_log.append({
                        "model": cand, "route": _route_of(cand),
                        "outcome": getattr(e, "code", "error") or "error",
                        "latency_ms": int((_time.time() - _nat0) * 1000),
                        "tokens": int((_fu or {}).get("total_tokens") or 0)
                        if isinstance(_fu, dict) else 0})
                    _ecode = getattr(e, "code", "") or ""
                    if _ecode == "BREAKER_OPEN":
                        continue  # prompt lane would breaker-open too; next lane
                    if _ecode != "RATE_LIMITED":
                        attempts += 1  # quota-dead lanes must not exhaust the walk (bench TSK-1130)
                    # Native failed after a good probe (real payload vs
                    # tiny ping): evict the verdict and fall through to
                    # the prompt lane for THIS candidate instead of
                    # skipping a possibly-working model entirely (HIGH).
                    self._native_evict(cand)
                    if attempts >= self.MAX_CHAIN:
                        continue
                except Exception as e:  # noqa: BLE001
                    _native_failed = True
                    last_err = GatewayError("BAD_RESPONSE",
                                            f"{cand}: {type(e).__name__}: {e}")
                    attempted.append(cand)
                    attempt_log.append({
                        "model": cand, "route": _route_of(cand),
                        "outcome": "BAD_RESPONSE",
                        "latency_ms": int((_time.time() - _nat0) * 1000), "tokens": 0})
                    attempts += 1
                    self._native_evict(cand)
                    if attempts >= self.MAX_CHAIN:
                        continue
                if not _native_failed:
                    _transient_streak = 0  # transport answered: throttle cleared
                    _merge_into(merged_usage, _nusage)
                    _action = None
                    try:
                        _calls = _msg.get("tool_calls") or []
                        if _calls:
                            _fn = (_calls[0] or {}).get("function") or {}
                            _raw = _fn.get("arguments")
                            _args = json.loads(_raw) if isinstance(_raw, str) else (_raw or {})
                            if not isinstance(_args, dict):
                                raise ProtocolError("PARSE_ERROR", "tool arguments not an object")
                            _called = _fn.get("name")
                            _action = _validate_action(
                                {"tool": native_rev.get(_called, _called), "args": _args})
                        elif str(_msg.get("content") or "").strip():
                            _action = extract_action(_msg["content"])
                        else:
                            raise ProtocolError("PARSE_ERROR", f"empty native reply from {cand}")
                    except (ProtocolError, json.JSONDecodeError, TypeError, ValueError) as _pe:
                        attempt_log.append({
                            "model": cand, "route": _route_of(cand),
                            "outcome": "parse_fail",
                            "latency_ms": int((_time.time() - _nat0) * 1000),
                            "tokens": int((_nusage or {}).get("total_tokens") or 0)
                            if isinstance(_nusage, dict) else 0})
                        attempted.append(cand)
                        attempts += 1
                        last_err = _pe
                        # Unusable native reply: evict verdict, fall
                        # through to prompt lane for this candidate.
                        self._native_evict(cand)
                        if attempts >= self.MAX_CHAIN:
                            continue
                    if _action is not None:
                        attempt_log.append({
                            "model": cand, "route": _route_of(cand),
                            "outcome": "parse_ok",
                            "latency_ms": int((_time.time() - _nat0) * 1000),
                            "tokens": int((_nusage or {}).get("total_tokens") or 0)
                            if isinstance(_nusage, dict) else 0})
                        self._sticky = cand
                        _action["_usage"] = dict(merged_usage)
                        _action["_model"] = cand
                        _action["_attempts"] = list(attempt_log)
                        _action["_native"] = True
                        return _action
                # _native_failed: prompt lane below tries this candidate.
            _at0 = _time.time()
            try:
                _ckw = {}
                if _accepts_timeout:
                    _ckw["timeout"] = _lane_timeout
                if _accepts_mt:
                    _ckw["max_tokens"] = _effort_mt
                text, usage = self.gateway.chat(cand, messages, **_ckw)
                _transient_streak = 0  # transport answered: throttle cleared
                used = cand
                attempt_log.append({
                    "model": cand, "outcome": "transport_ok",
                    "latency_ms": int((_time.time() - _at0) * 1000),
                    "route": _route_of(cand),
                    "tokens": int((usage or {}).get("total_tokens") or 0)
                    if isinstance(usage, dict) else 0})
                # Parse-fallthrough: an unparseable reply from this lane
                # tries the NEXT lane in the same turn instead of burning
                # a kernel repair cycle on the same lane (bench TSK-1074).
                try:
                    action = extract_action(text)
                except ProtocolError as _pe:
                    _merge_into(merged_usage, usage)
                    if isinstance(usage, dict) and usage:
                        usage_by_model[cand] = usage
                    for _a in attempt_log:
                        if _a["model"] == cand and _a["outcome"] == "transport_ok":
                            _a["outcome"] = "parse_fail"
                    attempted.append(cand)
                    attempts += 1
                    last_err = _pe
                    text = None
                    continue
                # Parseable: winner. Merge spend and finish the turn.
                _merge_into(merged_usage, usage)
                usage = merged_usage
                for _a in attempt_log:
                    if _a["model"] == cand and _a["outcome"] == "transport_ok":
                        _a["outcome"] = "parse_ok"
                self._sticky = cand
                action["_usage"] = usage
                action["_model"] = cand
                action["_attempts"] = list(attempt_log)
                return action
            except GatewayError as e:
                last_err = e
                attempted.append(cand)
                if _is_transient(e):
                    _transient_streak += 1
                _fu = getattr(e, "usage", None) or {}
                _merge_into(merged_usage, _fu)
                if _fu:
                    usage_by_model[cand] = _fu
                attempt_log.append({
                    "model": cand, "route": _route_of(cand),
                    "outcome": getattr(e, "code", "error") or "error",
                    "latency_ms": int((_time.time() - _at0) * 1000),
                    "tokens": int((_fu or {}).get("total_tokens") or 0)
                    if isinstance(_fu, dict) else 0})
                if getattr(e, "code", "") not in ("BREAKER_OPEN", "RATE_LIMITED"):
                    attempts += 1  # quota-dead lanes don't exhaust the chain walk
                continue
            except Exception as e:  # noqa: BLE001 - malformed lane must not kill the turn (H5)
                last_err = GatewayError("BAD_RESPONSE",
                                        f"{cand}: {type(e).__name__}: {e}")
                attempted.append(cand)
                attempt_log.append({
                    "model": cand, "route": _route_of(cand), "outcome": "BAD_RESPONSE",
                    "latency_ms": int((_time.time() - _at0) * 1000), "tokens": 0})
                attempts += 1
                continue
        # No lane produced a parseable reply. Raise the last failure with
        # full accounting attached (kernel ledgers usage on both paths).
        if last_err is None:
            last_err = GatewayError("PROVIDER_ERROR", "no model chain")
        try:
            last_err.attempted = ", ".join(attempted[:8]) or "none"
            last_err.model = attempted[-1] if attempted else self.model
            last_err.usage = dict(merged_usage)
            last_err.usage_by_model = usage_by_model
            last_err.attempts = list(attempt_log)
            # ProtocolError path expects underscore attrs (kernel repair ledger).
            last_err._usage = dict(merged_usage)
            last_err._model = attempted[-1] if attempted else self.model
            last_err._attempts = list(attempt_log)
        except Exception:  # noqa: BLE001
            pass
        raise last_err
