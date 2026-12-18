"""Offline provider roster probes.

Lists the models advertised by local/offline providers (Ollama-style
``GET /api/tags`` -> ``{"models": [{"name": ...}]}`` and
OpenAI-compatible ``GET /v1/models`` -> ``{"data": [{"id": ...}]}``).
Every provider is probed independently and reported, never raised on.
``urllib.request.urlopen`` is used at module level so tests can patch
``harnessd.providers.urllib.request.urlopen`` hermetically.
"""
import json
import urllib.request


def default_offline_providers():
    return [
        {"name": "ollama", "base_url": "http://127.0.0.1:11434", "kind": "ollama"}
    ]


def _read_response(response):
    """Return ``(body, status)`` from a urlopen response.

    Accepts real context-manager responses as well as plain test doubles
    exposing only ``read()``/``status``. ``status`` is an int or None.
    Exceptions from ``read()`` propagate to the per-provider handler.
    """
    if isinstance(response, (bytes, str)):
        return response, None
    enter = getattr(response, "__enter__", None)
    target = response
    entered = False
    if callable(enter):
        try:
            target = enter()
            entered = True
        except Exception:  # noqa: BLE001 - fall back to the raw response
            target = response
    status = getattr(target, "status", None)
    if not isinstance(status, int):
        alt = getattr(response, "status", None)
        status = alt if isinstance(alt, int) else None
    raw = None
    try:
        read = getattr(target, "read", None)
        if callable(read):
            raw = read()
        if not isinstance(raw, (bytes, str)) and target is not response:
            # Test double configured on the outer object rather than the
            # entered one: read that instead.
            direct = getattr(response, "read", None)
            if callable(direct):
                direct_raw = direct()
                if isinstance(direct_raw, (bytes, str)):
                    raw = direct_raw
    finally:
        if entered:
            exit_fn = getattr(response, "__exit__", None)
            if callable(exit_fn):
                try:
                    exit_fn(None, None, None)
                except Exception:  # noqa: BLE001
                    pass
    return raw, status


def _extract_models(parsed, kind):
    """Defensively pull model ids out of an ollama/openai-compatible body."""
    if isinstance(parsed, list):
        entries, key = parsed, "name"
        return _models_from_entries(entries, key)
    if not isinstance(parsed, dict):
        return []
    if "openai" in str(kind or "").lower():
        entries, key = parsed.get("data"), "id"
        alt_entries, alt_key = parsed.get("models"), "name"
    else:
        entries, key = parsed.get("models"), "name"
        alt_entries, alt_key = parsed.get("data"), "id"
    if not isinstance(entries, list):
        entries, key = alt_entries, alt_key
    return _models_from_entries(entries, key)


def _models_from_entries(entries, key):
    models = []
    if isinstance(entries, list):
        for entry in entries:
            if isinstance(entry, str):
                if entry:
                    models.append(entry)
            elif isinstance(entry, dict):
                value = (
                    entry.get(key)
                    or entry.get("name")
                    or entry.get("id")
                )
                if value:
                    models.append(str(value))
    return models


def _probe_one(provider):
    p = provider if isinstance(provider, dict) else {}
    name = p.get("name") or ""
    base_url = p.get("base_url") or ""
    try:
        if not base_url:
            raise ValueError("missing base_url")
        kind = str(p.get("kind") or "ollama").lower()
        models_path = p.get("models_path") or (
            "/v1/models" if "openai" in kind else "/api/tags"
        )
        url = str(base_url).rstrip("/") + "/" + str(models_path).lstrip("/")
        raw, status = _read_response(
            urllib.request.urlopen(url, timeout=2)
        )
        if isinstance(status, int) and status != 200:
            return {
                "name": name,
                "base_url": base_url,
                "reachable": False,
                "models": [],
                "error": f"HTTP {status}",
            }
        if isinstance(raw, bytes):
            text = raw.decode("utf-8", errors="replace")
        elif isinstance(raw, str):
            text = raw
        else:
            return {
                "name": name,
                "base_url": base_url,
                "reachable": False,
                "models": [],
                "error": "empty or unreadable response",
            }
        try:
            parsed = json.loads(text)
        except Exception as e:  # noqa: BLE001 - malformed JSON is reported
            return {
                "name": name,
                "base_url": base_url,
                "reachable": False,
                "models": [],
                "error": f"invalid JSON: {e}",
            }
        if not isinstance(parsed, (dict, list)):
            return {
                "name": name,
                "base_url": base_url,
                "reachable": False,
                "models": [],
                "error": "unexpected response shape",
            }
        return {
            "name": name,
            "base_url": base_url,
            "reachable": True,
            "models": _extract_models(parsed, kind),
            "error": None,
        }
    except Exception as e:  # noqa: BLE001 - per-provider, never raises
        return {
            "name": name,
            "base_url": base_url,
            "reachable": False,
            "models": [],
            "error": str(e) or type(e).__name__,
        }


def _roster(providers):
    """Normalize the roster argument to a list of provider dicts."""
    if isinstance(providers, dict):
        if "base_url" in providers or "name" in providers:
            return [providers]
        roster = []
        for key, value in providers.items():
            entry = dict(value) if isinstance(value, dict) else {"base_url": value}
            entry.setdefault("name", key)
            roster.append(entry)
        return roster
    try:
        return list(providers)
    except Exception:  # noqa: BLE001
        return []


def probe_offline(providers):
    """Probe each provider's model list. Never raises per-provider.

    Returns a list of {"name", "base_url", "reachable", "models",
    "error"} dicts, one per provider.
    """
    if not providers:
        return []
    roster = _roster(providers)
    results = []
    for provider in roster:
        try:
            results.append(_probe_one(provider))
        except Exception as e:  # noqa: BLE001 - belt and braces, never raises
            p = provider if isinstance(provider, dict) else {}
            results.append(
                {
                    "name": p.get("name") or "",
                    "base_url": p.get("base_url") or "",
                    "reachable": False,
                    "models": [],
                    "error": str(e) or type(e).__name__,
                }
            )
    return results
