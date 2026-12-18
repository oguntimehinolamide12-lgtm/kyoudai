"""Gateway: provider chat client with breakers + typed errors, and the
measured-only Doctor provider rows. Tagflow ignores native tools=, so the
default transport is the prompt protocol; capability probing is a later
phase (transport negotiation lives in pilots, failures degrade honestly).
"""
import json
import os
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path


def _default_api_key(base_url):
    """Bearer key for local gateways that require one (DeepAICode2API).

    Order: explicit env vars, then the key already configured for the
    deepaicode2api provider in ~/.config/opencode/opencode.json (never
    copied into this repo/config). Returns None for keyless providers."""
    # ALL implicit key fallbacks (env or scraped config) are scoped to
    # exact local endpoints — a misconfigured/attacker base_url must
    # never receive ambient credentials. Explicit per-connection keys
    # (connections.py) are the sanctioned path for remote providers.
    try:
        from urllib.parse import urlparse
        parsed = urlparse(base_url or "")
        loopback = parsed.hostname in ("127.0.0.1", "localhost", "::1")
        is_local_deepai = loopback and parsed.port == 10087
    except Exception:  # noqa: BLE001
        loopback = False
        is_local_deepai = False
    if not loopback:
        return None
    for var in ("KYOUDAI_MODEL_API_KEY", "DEEPAICODE2API_API_KEY"):
        if os.environ.get(var):
            return os.environ[var]
    # Scrape the OpenCode-config key ONLY for the exact local DeepAI
    # endpoint — never for a lookalike host containing "10087".
    if is_local_deepai:
        try:
            cfg = json.loads((Path.home() / ".config/opencode/opencode.json")
                             .read_text(encoding="utf-8"))
            prov = (cfg.get("provider") or {}).get("deepaicode2api") or {}
            key = (prov.get("options") or {}).get("apiKey") or prov.get("apiKey")
            if key:
                return key
        except Exception:  # noqa: BLE001 - keyless fallback, provider will 401 honestly
            pass
    return None


class _StripAuthRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that never forwards Authorization cross-host
    and refuses redirect loops (audit F5)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is None:
            return None
        try:
            from urllib.parse import urlparse as _up
            if _up(newurl).hostname != _up(req.full_url).hostname:
                new.remove_header("Authorization")
        except Exception:  # noqa: BLE001
            pass
        return new


def _gateway_opener():
    return urllib.request.build_opener(_StripAuthRedirectHandler())


# Install redirect-stripping opener process-wide once (urlopen then
# never forwards Authorization cross-host, in gateway or connections).
try:
    urllib.request.install_opener(_gateway_opener())
except Exception:  # noqa: BLE001
    pass


class GatewayError(Exception):
    # Transient upstream states (measured 2026-12-09 against the single
    # DeepAI account: instant 502s, 409 throttle conflicts, 429s). These
    # clear with a pause; everything else (400, BAD_RESPONSE, ...) does not.
    RETRYABLE_CODES = frozenset({
        "RATE_LIMITED", "PROVIDER_ERROR", "PROVIDER_UNREACHABLE",
        "HTTP_408", "HTTP_409", "HTTP_425", "HTTP_429"})

    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message

    @property
    def retryable(self):
        return self.code in self.RETRYABLE_CODES


class TagflowGateway:
    """OpenAI-compatible gateway client (Tagflow proxy or DeepAICode2API).

    Class name kept for import compatibility; provider identity comes from
    config (base_url / provider_name), never hardcoded."""

    def __init__(self, base_url="http://127.0.0.1:20129/v1", timeouts=None,
                 api_key=None, models=None, provider_name=None, routes=None,
                 retry_backoff_s=None):
        self.base_url = base_url.rstrip("/")
        self.timeouts = timeouts or {"tagflow-code-flash-1": 60, "tagflow-chat-27b": 180}
        # Pause before retrying a throttled lane (see GatewayError): an
        # instant retry against the same single-account upstream just
        # earns another instant 502. Pilots read this policy too.
        self.retry_backoff_s = tuple(retry_backoff_s) \
            if retry_backoff_s is not None else (2.0, 4.0, 8.0)
        self.api_key = api_key or _default_api_key(self.base_url)
        self.models = list(models) if models else \
            ["tagflow-code-flash-1", "tagflow-chat-27b"]
        if provider_name:
            self.provider_name = provider_name
        elif "10087" in self.base_url:
            self.provider_name = "DeepAICode2API"
        elif "20129" in self.base_url:
            self.provider_name = "Tagflow"
        else:
            self.provider_name = "OpenAI-compatible"
        self.breakers = {}  # model -> {"failures": int, "open_until": float}
        self._stream_empty = {}  # model -> consecutive empty-stream count
        self._breaker_lock = threading.Lock()
        # Multi-provider routing: model -> (base_url, api_key) for models
        # owned by non-primary saved connections (e.g. freellmapi lanes
        # used as fallbacks while DeepAI stays primary). Unrouted models
        # use the primary base_url/api_key.
        self.routes = dict(routes or {})

    def set_routes(self, routes):
        self.routes = dict(routes or {})
        # Route changes invalidate probe verdicts: a model may now live
        # on a different provider (connections apply) — stale "native
        # supported" must not send tools= to the wrong backend.
        try:
            cache = self.__dict__.get("_native_cache")
            if isinstance(cache, dict):
                cache.clear()
        except Exception:  # noqa: BLE001
            pass
        try:
            self.__dict__.pop("_probe_results", None)
        except Exception:  # noqa: BLE001
            pass

    _lock_guard = threading.Lock()

    def _route_for(self, model):
        r = self.routes.get(model)
        if r:
            try:
                base, key = r
            except Exception:  # noqa: BLE001 - malformed route falls back to primary
                return self.base_url, self.api_key
            return (base or self.base_url).rstrip("/"), key
        return self.base_url, self.api_key

    # Honest client UA on every outbound request: Python-urllib's
    # default UA is hard-blocked by some providers' Cloudflare rules
    # (403/1010 measured live against Novita; kyoudai/2.0 passes).
    USER_AGENT = "kyoudai/2.0"

    def _headers(self, extra=None):
        h = dict(extra or {})
        h.setdefault("User-Agent", self.USER_AGENT)
        if self.api_key:
            h["Authorization"] = f"Bearer {self.api_key}"
        return h

    def _get_breaker_lock(self):
        # Double-checked locking via class guard: lazy init must not mint
        # two locks for lock-less (legacy/unpickled) instances.
        lock = self.__dict__.get("_breaker_lock")
        if lock is None:
            with TagflowGateway._lock_guard:
                lock = self.__dict__.get("_breaker_lock")
                if lock is None:
                    lock = threading.Lock()
                    self._breaker_lock = lock
        return lock

    def reset_breakers(self):
        with self._get_breaker_lock():
            try:
                self.breakers.clear()
            except AttributeError:
                self.breakers = {}

    def _open(self, model):
        with self._get_breaker_lock():
            st = self.breakers.get(model)
            if st and time.time() < st.get("open_until", 0):
                raise GatewayError("BREAKER_OPEN", f"breaker open for {model}")

    def _fail(self, model):
        with self._get_breaker_lock():
            st = self.breakers.setdefault(model, {"failures": 0, "open_until": 0})
            st["failures"] += 1
            if st["failures"] >= 3:
                st["open_until"] = time.time() + 60

    def _succeed(self, model):
        with self._get_breaker_lock():
            st = self.breakers.get(model)
            if st:
                st["failures"] = 0
                st["open_until"] = 0

    def breaker_state(self, model):
        with self._get_breaker_lock():
            st = dict(self.breakers.get(model) or {})
        return {"state": "open" if time.time() < st.get("open_until", 0) else "closed",
                "retry_at_ms": int(st["open_until"] * 1000) if st.get("open_until") else None,
                "failures": st.get("failures", 0)}

    @staticmethod
    def _http_error(code, model):
        """Map an HTTP status to a typed GatewayError. 408/409/425/429 are
        upstream throttle/timeout states on the measured DeepAI lanes
        (409 = account-busy conflict) -> RATE_LIMITED, i.e. retryable
        after backoff; 5xx -> PROVIDER_ERROR; other 4xx stay HTTP_<code>."""
        if code in (408, 409, 425, 429):
            return GatewayError("RATE_LIMITED", f"HTTP {code} from {model}")
        if code >= 500:
            return GatewayError("PROVIDER_ERROR", f"HTTP {code} from {model}")
        return GatewayError(f"HTTP_{code}", f"HTTP {code} from {model}")

    @staticmethod
    def _error_retryable(err):
        return getattr(err, "code", None) in GatewayError.RETRYABLE_CODES

    def _backoff_delay(self, attempt_index, remaining_s, reserve_s=5.0):
        """Seconds to pause before the next attempt, or 0 when the policy
        is empty or the remaining budget cannot spare it."""
        policy = getattr(self, "retry_backoff_s", ()) or ()
        if not policy:
            return 0.0
        delay = float(policy[min(int(attempt_index), len(policy) - 1)])
        spare = float(remaining_s) - float(reserve_s)
        return min(delay, spare) if spare > 0 else 0.0

    def list_models(self):
        req = urllib.request.Request(f"{self.base_url}/models",
                                     headers=self._headers())
        with urllib.request.urlopen(req, timeout=10) as r:
            data = json.loads(r.read().decode("utf-8"))
        return [m.get("id") for m in data.get("data", []) if m.get("id")]

    @staticmethod
    def _content_to_text(v):
        """Coerce an OpenAI content value (str | parts list | dict) to text."""
        if v is None:
            return ""
        if isinstance(v, str):
            return v
        if isinstance(v, list):
            parts = []
            for item in v:
                parts.append(TagflowGateway._content_to_text(item))
            return "".join(parts)
        if isinstance(v, dict):
            for k in ("text", "content", "value"):
                if isinstance(v.get(k), str):
                    return v[k]
            return ""
        return str(v)

    @staticmethod
    def _parse_sse(raw: str):
        """Assemble (text, usage) from an OpenAI-style SSE chunk stream."""
        contents, usage = [], {}
        for line in raw.splitlines():
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]" or not data:
                continue
            try:
                obj = json.loads(data)
            except json.JSONDecodeError:
                continue
            if isinstance(obj.get("usage"), dict):
                usage = obj["usage"]
            for ch in obj.get("choices") or []:
                if not isinstance(ch, dict):
                    continue
                delta = ch.get("delta") or {}
                txt = ""
                if isinstance(delta, dict) and delta.get("content") is not None:
                    txt = TagflowGateway._content_to_text(delta.get("content"))
                elif isinstance(ch.get("message"), dict) and ch["message"].get("content") is not None:
                    txt = TagflowGateway._content_to_text(ch["message"].get("content"))
                elif ch.get("text") is not None:
                    txt = TagflowGateway._content_to_text(ch.get("text"))
                if txt:
                    contents.append(txt)
        return "".join(contents), usage

    def _request_chat(self, model, messages, timeout, stream, max_tokens=4096):
        """One chat attempt. Returns (text, usage); raises GatewayError.
        Caller owns breaker bookkeeping."""
        payload = {
            "model": model,
            "messages": messages,
            "temperature": 0,
            # Reasoning models burn completion budget on reasoning_tokens
            # before visible content; 600 starved real prompts into empty
            # replies (observed live). 4096 default leaves room for one
            # action block; judge/chat callers pass tighter caps (1024/512).
            "max_tokens": int(max_tokens) if max_tokens else 4096,
        }
        if stream:
            payload["stream"] = True
            payload["stream_options"] = {"include_usage": True}
        body = json.dumps(payload).encode("utf-8")
        route_base, route_key = self._route_for(model)
        _hdrs = {"Content-Type": "application/json", "User-Agent": self.USER_AGENT}
        if route_key:
            _hdrs["Authorization"] = f"Bearer {route_key}"
        req = urllib.request.Request(
            f"{route_base}/chat/completions", data=body,
            headers=_hdrs, method="POST")
        try:
            with urllib.request.urlopen(
                    req, timeout=timeout or self.timeouts.get(model, 120)) as r:
                raw = r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            raise self._http_error(e.code, model)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise GatewayError("PROVIDER_UNREACHABLE", str(e))
        stripped = raw.lstrip()
        if stripped.startswith("data:") or "\ndata:" in raw[:4000]:
            return self._parse_sse(raw)
        try:
            data = json.loads(raw)
            text = self._content_to_text(data["choices"][0]["message"]["content"])
        except (KeyError, IndexError, TypeError, json.JSONDecodeError):
            raise GatewayError("BAD_RESPONSE", f"unexpected response shape: {raw[:200]}")
        return text or "", data.get("usage") or {}

    def chat(self, model, messages, timeout=None, max_tokens=4096):
        """Chat completion via streaming (assembled client-side).

        Measured live: DeepAICode2API lanes frequently return EMPTY content
        on non-streaming requests for the same prompts that stream back
        complete replies (the DeepAI app streams — that's why it works
        there). So: stream first; fall back to one non-streaming attempt
        when streaming errors or assembles empty (providers without SSE);
        only then fail honestly as BAD_RESPONSE."""
        self._open(model)
        t0 = time.time()
        last_err = None
        merged = {}

        def _merge(u):
            for _k, _v in (u or {}).items():
                if isinstance(_v, (int, float)) and not isinstance(_v, bool):
                    merged[_k] = merged.get(_k, 0) + _v
                elif _k not in merged:
                    merged[_k] = _v

        # Transport memory: lanes that repeatedly stream back empty get
        # tried non-streaming first (saves a full wasted round-trip).
        order = (False, True) if self._stream_empty.get(model, 0) >= 2 else (True, False)
        # Split the total budget across transports: first gets half,
        # second gets whatever remains (deadline enforced by pilot too).
        _budget = float(timeout) if timeout else float(self.timeouts.get(model, 120) or 120)
        for _i, stream in enumerate(order):
            _elapsed = time.time() - t0
            _remain = _budget - _elapsed
            if _remain <= 1:
                break
            _try_timeout = _remain / 2 if _i == 0 else _remain
            try:
                try:
                    text, usage = self._request_chat(model, messages, _try_timeout, stream,
                                                     max_tokens=max_tokens)
                except TypeError as _te:
                    if "max_tokens" not in str(_te):
                        raise
                    text, usage = self._request_chat(model, messages, _try_timeout, stream)
                _merge(usage)
            except GatewayError as e:
                _merge(getattr(e, "usage", None))
                last_err = e
                # Throttle-class failures (409/429/5xx/unreachable) clear
                # with a pause; an instant second transport against the
                # same upstream account just re-earns the same instant
                # 502. Empty-stream fallback below stays instant (shape,
                # not throttle). Bounded by the remaining budget.
                if _i < len(order) - 1 and self._error_retryable(e):
                    _delay = self._backoff_delay(
                        _i, _budget - (time.time() - t0))
                    if _delay > 0:
                        time.sleep(_delay)
                continue
            if (text or "").strip():
                self._succeed(model)
                if stream:
                    self._stream_empty[model] = 0
                elif order[0] is False:
                    # Non-stream-first win: decay by one so healed lanes
                    # get re-probed periodically (not a permanent ratchet),
                    # but fallback success within the same call doesn't
                    # erase the learned preference.
                    self._stream_empty[model] = max(
                        0, self._stream_empty.get(model, 0) - 1)
                usage = dict(merged)
                usage["latency_ms"] = int((time.time() - t0) * 1000)
                usage["streamed"] = stream
                return text, usage
            if stream:
                self._stream_empty[model] = self._stream_empty.get(model, 0) + 1
            last_err = GatewayError("BAD_RESPONSE", f"empty content from {model}")
        # One logical chat() failure counts once, even though both
        # transports were tried (no double-strike against the breaker).
        self._fail(model)
        if last_err is None:
            last_err = GatewayError("BAD_RESPONSE", f"empty content from {model}")
        try:
            last_err.usage = dict(merged)
        except Exception:  # noqa: BLE001
            pass
        raise last_err

    @staticmethod
    def _parse_sse_native(raw: str):
        """Assemble (message, usage) from an SSE tool-calling stream:
        content fragments concatenate; tool_call arguments fragments
        concatenate per index."""
        contents, usage = [], {}
        calls = {}
        order = []
        for line in raw.splitlines():
            if not line.startswith("data:"):
                continue
            data = line[5:].strip()
            if data == "[DONE]" or not data:
                continue
            try:
                obj = json.loads(data)
            except json.JSONDecodeError:
                continue
            if isinstance(obj.get("usage"), dict):
                usage = obj["usage"]
            for ch in obj.get("choices") or []:
                if not isinstance(ch, dict):
                    continue
                delta = ch.get("delta") or ch.get("message") or {}
                if isinstance(delta, dict):
                    if delta.get("content"):
                        contents.append(TagflowGateway._content_to_text(delta["content"]))
                    for tc in delta.get("tool_calls") or []:
                        if not isinstance(tc, dict):
                            continue
                        idx = tc.get("index", len(order))
                        slot = calls.get(idx)
                        if slot is None:
                            fn = tc.get("function") or {}
                            slot = {"id": tc.get("id") or "",
                                    "function": {"name": fn.get("name") or "",
                                                 "arguments": fn.get("arguments") or ""}}
                            calls[idx] = slot
                            order.append(idx)
                        else:
                            fn = tc.get("function") or {}
                            if fn.get("name"):
                                slot["function"]["name"] += fn["name"]
                            if fn.get("arguments"):
                                slot["function"]["arguments"] += fn["arguments"]
                            if tc.get("id"):
                                slot["id"] = tc["id"]
        msg = {"content": "".join(contents) or None,
               "tool_calls": [calls[i] for i in order] or []}
        return msg, usage

    def chat_native(self, model, messages, tools, timeout=None, max_tokens=4096):
        """One native tool-calling attempt. Returns (message_dict, usage).
        Breaker-owned like chat(): _open gates, _succeed/_fail record."""
        self._open(model)
        base, key = self._route_for(model)
        payload = {
            "model": model,
            "messages": messages,
            "temperature": 0,
            "max_tokens": int(max_tokens) if max_tokens else 4096,
            "tools": tools,
            "tool_choice": "auto",
        }
        body = json.dumps(payload).encode("utf-8")
        hdrs = {"Content-Type": "application/json", "User-Agent": self.USER_AGENT}
        if key:
            hdrs["Authorization"] = f"Bearer {key}"
        req = urllib.request.Request(f"{base}/chat/completions", data=body,
                                     headers=hdrs, method="POST")
        try:
            with urllib.request.urlopen(
                    req, timeout=timeout or self.timeouts.get(model, 120)) as r:
                raw = r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            self._fail(model)
            raise self._http_error(e.code, model)
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            self._fail(model)
            raise GatewayError("PROVIDER_UNREACHABLE", str(e))
        # Stream-only lanes (DeepAI measured) may answer SSE even when we
        # did not ask for it: assemble tool_calls from deltas.
        stripped = raw.lstrip()
        msg, usage = None, {}
        if stripped.startswith("data:") or "\ndata:" in raw[:4000]:
            msg, usage = self._parse_sse_native(raw)
        else:
            try:
                data = json.loads(raw)
                msg = data["choices"][0]["message"]
                usage = data.get("usage") or {}
            except (KeyError, IndexError, TypeError, json.JSONDecodeError):
                self._fail(model)
                raise GatewayError("BAD_RESPONSE",
                                   f"unexpected response shape: {raw[:200]}")
        if usage:
            usage = dict(usage)
        msg = msg or {}
        if msg.get("tool_calls") or str(msg.get("content") or "").strip():
            self._succeed(model)
        else:
            self._fail(model)
            err = GatewayError("BAD_RESPONSE", f"empty native reply from {model}")
            err.usage = usage
            raise err
        return msg, usage

    def native_tools_probe(self, model, timeout=30):
        """Probe whether this (provider, model) honors OpenAI tool calling.

        Sends one tiny ping-function call non-streaming. Returns
        {model, supported, latency_ms, error, usage} — never raises.
        Breaker-aware (open breaker returns BREAKER_OPEN without a call,
        failures/successes recorded) and cooldown-cached per model
        (60s): the /api/providers/native-probe endpoint and the pilot
        share this so a probe cannot be looped into unaccounted spend."""
        import time as _time
        cached = (self.__dict__.get("_probe_results") or {}).get(model)
        if cached and _time.time() - cached[0] < 60:
            out = dict(cached[1])
            out["cached"] = True
            return out
        try:
            self._open(model)
        except GatewayError as e:
            return {"model": model, "supported": False, "latency_ms": 0,
                    "error": getattr(e, "code", "BREAKER_OPEN"), "usage": {}}
        except Exception:  # noqa: BLE001 - legacy/mock gateways w/o breaker
            pass
        base, key = self._route_for(model)
        payload = {
            "model": model,
            "messages": [{"role": "user", "content": "Call the ping tool with value 1."}],
            "temperature": 0,
            "max_tokens": 256,
            "tools": [{"type": "function", "function": {
                "name": "ping",
                "description": "Return a ping",
                "parameters": {"type": "object",
                               "properties": {"value": {"type": "integer"}},
                               "required": ["value"]}}}],
            "tool_choice": "auto",
        }
        body = json.dumps(payload).encode("utf-8")
        hdrs = {"Content-Type": "application/json", "User-Agent": self.USER_AGENT}
        if key:
            hdrs["Authorization"] = f"Bearer {key}"
        req = urllib.request.Request(f"{base}/chat/completions", data=body,
                                     headers=hdrs, method="POST")
        t0 = _time.time()

        def _result(supported, error, finish_reason=None, usage=None):
            out = {"model": model, "supported": supported,
                   "latency_ms": int((_time.time() - t0) * 1000),
                   "error": error, "finish_reason": finish_reason,
                   "usage": dict(usage or {})}
            try:
                store = self.__dict__.setdefault("_probe_results", {})
                store[model] = (_time.time(), dict(out))
            except Exception:  # noqa: BLE001
                pass
            return out

        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                raw = r.read().decode("utf-8", "replace")
            stripped = raw.lstrip()
            if stripped.startswith("data:") or "\ndata:" in raw[:4000]:
                msg, usage = self._parse_sse_native(raw)
                finish = "tool_calls" if msg.get("tool_calls") else None
            else:
                data = json.loads(raw)
                msg = ((data.get("choices") or [{}])[0].get("message") or {})
                usage = data.get("usage") or {}
                finish = (data.get("choices") or [{}])[0].get("finish_reason")
            supported = bool(msg.get("tool_calls"))
            if supported or str(msg.get("content") or "").strip():
                try:
                    self._succeed(model)
                except Exception:  # noqa: BLE001
                    pass
            else:
                try:
                    self._fail(model)
                except Exception:  # noqa: BLE001
                    pass
            return _result(supported, None, finish, usage)
        except urllib.error.HTTPError as e:
            try:
                self._fail(model)
            except Exception:  # noqa: BLE001
                pass
            return _result(False, f"HTTP {e.code}")
        except Exception as e:  # noqa: BLE001 - probe reports, never raises
            try:
                self._fail(model)
            except Exception:  # noqa: BLE001
                pass
            return _result(False, f"{type(e).__name__}: {e}"[:200])

    def doctor(self):
        """Measured provider rows only: reachable = catalog presence right now.
        Trust/p95/counts are unmeasured -> None/0, never fabricated."""
        try:
            models = self.list_models()
            reachable = True
            err = None
        except Exception as e:  # noqa: BLE001 - Doctor reports, never raises
            models, reachable, err = [], False, str(e)
        rows = []
        for mid in self.models:
            present = mid in models
            rows.append({
                "provider": self.provider_name, "model": mid,
                "trust_grade": None, "trust_score": None,
                "p95_ms": None, "n": 0,
                "quota": {"headroom_pct": None, "label": "unmetered-local"},
                "last_error": None if reachable and present else
                              {"class": "CONNECTION", "at_ms": int(time.time() * 1000)},
                "breaker": self.breaker_state(mid),
                "freshness": "LIVE" if reachable and present else "CHECK_FAILED",
                "native_tools": False,
                "reachable": bool(reachable and present),
                "catalog_only": False,
            })
        return {"checked_at_ms": int(time.time() * 1000), "providers": rows,
                "proxy_error": err}
