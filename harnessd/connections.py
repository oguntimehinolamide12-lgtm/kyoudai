"""Provider connections: user-added API keys + pulled model catalogs.

Keys are custody-bound: the passphrase vault when one is configured
(env KYOUDAI_VAULT_PASSPHRASE or desktop keyring), otherwise a local
0600 secrets file in the state dir — the custody mode is reported
honestly in every response and keys are never returned over the API.
Metadata (base_url, pulled models, key hint) lives in connections.json.
"""
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

from .vault import SecretsVault, VaultAuthError


def _meta_path(state):
    return Path(state) / "connections.json"


def _secrets_path(state):
    return Path(state) / "secrets.json"


def _load_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        return default


def _save_json(path, data, mode_owner_only=False):
    """Atomic write. Owner-only files are created via mkstemp (0600 from
    birth, like vault.py) — never written world-readable then chmodded."""
    import tempfile
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=str(path.parent),
                                    prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(json.dumps(data, indent=1))
            f.flush()
            os.fsync(f.fileno())
        if mode_owner_only:
            try:
                os.chmod(tmp, 0o600)
            except OSError:
                pass
        os.replace(tmp, path)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _load_meta(state):
    """Connections metadata. Corrupt files are quarantined aside (never
    silently wiped by the next save) and reported on stderr."""
    path = _meta_path(state)
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        import sys as _sys
        import time as _time
        aside = path.with_suffix(f".corrupt-{int(_time.time() * 1000)}.json")
        try:
            os.replace(path, aside)
        except OSError:
            pass
        print(f"[kyoudai] WARNING: corrupt connections.json quarantined to "
              f"{aside.name} ({e!r})", file=_sys.stderr)
        return {}
    if not isinstance(data, dict):
        return {}
    # Backfill key_origin for legacy entries (saved before origin
    # binding existed): bind to the currently recorded base_url so a
    # later tamper of base_url is detected instead of silently trusted.
    # Persisted atomically here (TOFU window: a tamper before the
    # first post-upgrade load+save could still be blessed, but every
    # restart now seals the binding on disk instead of re-deriving it
    # from whatever base_url happens to be there next time).
    _backfilled = False
    for _entry in data.values():
        if isinstance(_entry, dict) and _entry.get("key_hint") \
                and not _entry.get("key_origin") and _entry.get("base_url"):
            _entry["key_origin"] = _origin_of(_entry["base_url"])
            _backfilled = True
    if _backfilled:
        try:
            _save_json(_meta_path(state), data)
        except Exception:  # noqa: BLE001 - in-memory binding still applies
            pass
    return data


def _vault(state):
    from .vault import get_configured_passphrase
    pw = get_configured_passphrase()
    if not pw:
        return None
    return SecretsVault(Path(state) / "vault.json", pw)


def _store_key(state, name, key):
    vault = _vault(state)
    if vault is not None:
        vault.set(f"provider:{name}", key)
        return "vault"
    data = _load_json(_secrets_path(state), {})
    if not isinstance(data, dict):
        data = {}
    data[name] = key
    _save_json(_secrets_path(state), data, mode_owner_only=True)
    return "local-file-0600"


def read_key(state, name):
    vault = _vault(state)
    if vault is not None:
        try:
            v = vault.get(f"provider:{name}")
        except VaultAuthError:
            v = None
        if v:
            return v
    data = _load_json(_secrets_path(state), {})
    if isinstance(data, dict):
        return data.get(name)
    return None


def _delete_key(state, name):
    vault = _vault(state)
    if vault is not None:
        try:
            vault.delete(f"provider:{name}")
        except VaultAuthError:
            pass
    p = _secrets_path(state)
    data = _load_json(p, {})
    if isinstance(data, dict) and name in data:
        del data[name]
        _save_json(p, data, mode_owner_only=True)


def _hint(key):
    if not key:
        return None
    return "…" + key[-4:] if len(key) >= 4 else "…"


def models_url_candidates(base_url):
    base = (base_url or "").strip().rstrip("/")
    if not base:
        return []
    if base.endswith("/models"):
        return [base]
    if base.endswith("/v1"):
        return [base + "/models"]
    return [base + "/v1/models", base + "/models"]


def test_endpoint(base_url, api_key=None, timeout=10):
    """GET the models catalog with/without the key. Never raises.
    Returns {ok, latency_ms, endpoint, models, count, error, status}."""
    out = {"ok": False, "latency_ms": None, "endpoint": None, "models": [],
           "count": 0, "error": None, "status": None}
    candidates = models_url_candidates(base_url)
    if not candidates:
        out["error"] = "base_url required"
        return out
    # Honest client UA: Python-urllib's default UA is hard-blocked by
    # some providers' Cloudflare rules (HTTP 403/1010, measured live
    # against Novita) while kyoudai/2.0 passes.
    headers = {"Content-Type": "application/json", "User-Agent": "kyoudai/2.0"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    last_err = None
    for url in candidates:
        t0 = time.time()
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read().decode("utf-8", "replace")
                status = r.status
            data = json.loads(body)
            items = [m for m in data.get("data", []) if isinstance(m, dict) and m.get("id")]
            models = [m.get("id") for m in items]
            # Providers like DeepAICode2API annotate each model with a
            # free/premier flag (deepai.free). Capture the free subset
            # when present so config/routes can honour free-plan limits.
            free_models = None
            if any(isinstance(m.get("deepai"), dict) and "free" in m["deepai"] for m in items):
                free_models = [m["id"] for m in items
                               if (m.get("deepai") or {}).get("free")]
            out.update(ok=True, latency_ms=int((time.time() - t0) * 1000),
                       endpoint=url, models=models, count=len(models),
                       free_models=free_models,
                       status=status, error=None)
            return out
        except urllib.error.HTTPError as e:
            last_err = f"HTTP {e.code} from {url}"
            out["status"] = e.code
            try:
                detail = e.read().decode("utf-8", "replace")[:200]
                if api_key and api_key in detail:
                    detail = detail.replace(api_key, "…")
                last_err += f": {detail}"
            except Exception:  # noqa: BLE001
                pass
        except Exception as e:  # noqa: BLE001 - probe reports, never raises
            last_err = f"{type(e).__name__}: {e} ({url})"
    out["error"] = last_err
    return out


def _sanitize(name, entry):
    return {
        "name": name,
        "base_url": entry.get("base_url", ""),
        "key_hint": entry.get("key_hint"),
        "custody": entry.get("custody"),
        "models": entry.get("models") or [],
        "models_count": len(entry.get("models") or []),
        "free_models": entry.get("free_models"),
        "free_models_count": (len(entry["free_models"])
                              if isinstance(entry.get("free_models"), list) else None),
        "models_checked_ms": entry.get("models_checked_ms"),
        "key_origin": entry.get("key_origin"),
        "last_test_ok": entry.get("last_test_ok"),
        "last_test_error": entry.get("last_test_error"),
        "active": bool(entry.get("active")),
    }


def _origin_of(url):
    """scheme://host[:port] with default ports normalized (80/443)."""
    try:
        from urllib.parse import urlparse
        p = urlparse(url or "")
        scheme = (p.scheme or "http").lower()
        host = (p.hostname or "").lower()
        port = p.port or (443 if scheme == "https" else 80)
        return f"{scheme}://{host}:{port}"
    except Exception:  # noqa: BLE001
        return ""


def _key_usable(entry, base_url):
    """Stored key may only be used when the target origin matches the
    origin recorded at save time (metadata tampering cannot redirect a
    key to a new host). Legacy entries without key_origin: bind on
    first verified use elsewhere; here origin equality on base_url is
    enforced by callers via same-host checks."""
    bound = entry.get("key_origin")
    if not bound:
        # Fail closed when a key exists but was never origin-bound
        # (entries via _load_meta get backfilled+persisted, so an
        # unbound hint here means a bypassed/tampered record).
        return not entry.get("key_hint")
    return bound == _origin_of(base_url)


def list_connections(state):
    meta = _load_meta(state)
    conns = [_sanitize(n, meta[n]) for n in sorted(meta)]
    active = next((c["name"] for c in conns if c["active"]), None)
    return {"connections": conns, "active": active}


def save_connection(state, name, base_url, api_key=None):
    """Store (or update) a connection and pull its full model catalog.
    Existing key is kept when api_key is empty/None."""
    name = (name or "").strip()
    base_url = (base_url or "").strip()
    if not name:
        return {"ok": False, "error": "name required"}
    if not base_url:
        return {"ok": False, "error": "base_url required"}
    meta = _load_meta(state)
    entry = meta.get(name) or {}
    # Key-host binding: a stored key is only ever sent to the base_url it
    # was saved for. Reusing a connection name with a different URL (and
    # no new key) tests WITHOUT the stored key — never forwards secrets
    # to a new host (confused-deputy guard).
    stored_url = (entry.get("base_url") or "").strip().rstrip("/")
    same_host = stored_url and stored_url == base_url.rstrip("/")
    key = api_key or (read_key(state, name) if same_host else None)
    custody = entry.get("custody")
    if api_key:
        custody = _store_key(state, name, api_key)
        key = api_key
        entry["key_origin"] = _origin_of(base_url)
    elif stored_url and not same_host:
        # URL changed with no replacement key: expire the stored key so
        # refresh/apply can never send it to the new host later.
        _delete_key(state, name)
        custody = None
        key = None
        entry.pop("key_origin", None)
    if key and not entry.get("key_origin"):
        entry["key_origin"] = _origin_of(base_url)
    test = test_endpoint(base_url, key)
    entry.update({
        "base_url": base_url,
        "key_hint": _hint(key),
        "custody": custody,
        "models": test["models"] if test["ok"] else (entry.get("models") or []),
        "free_models": (test.get("free_models") if test.get("free_models") is not None
                        else entry.get("free_models")),
        "models_checked_ms": int(time.time() * 1000) if test["ok"] else entry.get("models_checked_ms"),
        "last_test_ok": test["ok"],
        "last_test_error": test["error"],
        "last_test_ms": int(time.time() * 1000),
    })
    entry.pop("_key", None)
    meta[name] = entry
    _save_json(_meta_path(state), meta)
    return {"ok": True, "connection": _sanitize(name, entry), "test": test}


def refresh_connection(state, name):
    meta = _load_meta(state)
    entry = meta.get(name)
    if not entry:
        return {"ok": False, "error": "NOT_FOUND"}
    key = read_key(state, name)
    if key and not _key_usable(entry, entry.get("base_url", "")):
        # Recorded origin no longer matches the stored base_url
        # (tampered metadata): never send the key; expire it.
        _delete_key(state, name)
        key = None
        entry.pop("key_origin", None)
        entry["custody"] = None
    test = test_endpoint(entry.get("base_url", ""), key)
    if test["ok"]:
        entry["models"] = test["models"]
        if test.get("free_models") is not None:
            entry["free_models"] = test["free_models"]
        entry["models_checked_ms"] = int(time.time() * 1000)
    entry["last_test_ok"] = test["ok"]
    entry["last_test_error"] = test["error"]
    entry["last_test_ms"] = int(time.time() * 1000)
    meta[name] = entry
    _save_json(_meta_path(state), meta)
    return {"ok": test["ok"], "connection": _sanitize(name, entry), "test": test}


def delete_connection(state, name):
    meta = _load_meta(state)
    if name not in meta:
        return {"ok": False, "error": "NOT_FOUND"}
    del meta[name]
    _save_json(_meta_path(state), meta)
    _delete_key(state, name)
    return {"ok": True, "deleted": name}


def _strip_jsonc_comments(text):
    out = []
    for line in text.splitlines():
        stripped = line
        # remove // comments not part of a URL (https://...)
        idx = stripped.find("//")
        while idx > 0 and stripped[idx - 1] == ":":
            idx = stripped.find("//", idx + 2)
        if idx >= 0:
            stripped = stripped[:idx]
        out.append(stripped)
    return "\n".join(out)


def import_opencode_providers(state, config_path=None):
    """Beam every provider defined in the user's OpenCode config into
    Kyoudai connections: baseURL + apiKey from
    ~/.config/opencode/opencode.json (or .jsonc), each tested and its
    full model catalog pulled. Keys go through normal custody and are
    never returned. Providers without a baseURL are skipped honestly."""
    home = Path.home() / ".config" / "opencode"
    candidates = [Path(config_path)] if config_path else \
        [home / "opencode.json", home / "opencode.jsonc"]
    path = next((p for p in candidates if Path(p).is_file()), None)
    if path is None:
        return {"ok": False, "error": "opencode config not found", "imported": [], "skipped": []}
    raw = Path(path).read_text(encoding="utf-8", errors="replace")
    try:
        cfg = json.loads(raw)
    except Exception:  # noqa: BLE001 - jsonc comments
        cfg = json.loads(_strip_jsonc_comments(raw))
    providers = cfg.get("provider") or {}
    if not isinstance(providers, dict):
        providers = {}
    imported, skipped = [], []
    for name in sorted(providers):
        prov = providers[name] or {}
        opts = prov.get("options") or {}
        base = opts.get("baseURL") or prov.get("baseURL") or prov.get("base_url")
        if not base:
            skipped.append({"name": name, "reason": "no baseURL in opencode config"})
            continue
        key = opts.get("apiKey") or prov.get("apiKey")
        if isinstance(key, str) and key.startswith("{"):
            key = None  # env-template like "{env:FOO}" — not a literal key
        res = save_connection(state, name, str(base), key or None)
        if res.get("ok"):
            imported.append(res["connection"])
        else:
            skipped.append({"name": name, "reason": res.get("error", "save failed")})
    return {"ok": True, "source": str(path), "imported": imported, "skipped": skipped}


def _tasks_in_flight(kernel):
    """True if any kernel task currently has an alive worker thread.

    Duck-typed: kernel.tasks (when present) maps task_id -> runtime dict
    with a "thread" entry (the kernel's own shape), a bare thread, or a
    runtime object with a .thread attribute. Kernels without .tasks (or
    with no alive thread) are never in flight."""
    tasks = getattr(kernel, "tasks", None)
    if not tasks:
        return False
    try:
        values = tasks.values() if hasattr(tasks, "values") else tasks
    except Exception:  # noqa: BLE001 - a guard must never crash activation
        return False
    try:
        runtimes = list(values)
    except Exception:  # noqa: BLE001
        return False
    for rt in runtimes:
        thread = None
        if isinstance(rt, dict):
            thread = rt.get("thread")
        elif hasattr(rt, "is_alive"):
            thread = rt
        else:
            thread = getattr(rt, "thread", None)
        if thread is None:
            continue
        try:
            if thread.is_alive():
                return True
        except Exception:  # noqa: BLE001
            continue
    return False


def _reset_gateway_breakers(gw):
    """Clear breaker state under the gateway lock when it offers one."""
    reset = getattr(gw, "reset_breakers", None)
    if callable(reset):
        try:
            reset()
            return
        except Exception:  # noqa: BLE001 - fall through to direct reset
            pass
    lock = getattr(gw, "_breaker_lock", None) or getattr(gw, "_lock", None)
    if lock is not None:
        with lock:
            try:
                gw.breakers.clear()
            except AttributeError:
                gw.breakers = {}
    else:
        gw.breakers = {}


def build_routes(state):
    """model -> (base_url, api_key) for every saved connection's pulled
    catalog (multi-provider routing: inactive providers stay reachable
    as fallbacks through the gateway). Keys never leave this process."""
    routes = {}
    conns = list_connections(state)["connections"]
    # Active (primary) provider FIRST: it wins every model-name collision.
    # Non-primary connections must never silently shadow primary models
    # (route-collapse audit F1). Ledger-visible via stderr on collision.
    conns.sort(key=lambda c: (0 if c.get("active") else 1, c["name"]))
    for c in conns:
        if c.get("last_test_ok") is False:
            continue  # dead/stale catalog must not route (audit H6c)
        if c.get("key_origin") and c["key_origin"] != _origin_of(c.get("base_url", "")):
            import sys as _sys
            print(f"[kyoudai] WARNING: skipping routes for {c['name']}: key origin "
                  f"{c['key_origin']} != base origin {_origin_of(c.get('base_url',''))}",
                  file=_sys.stderr)
            continue
        key = read_key(state, c["name"])
        # Free-plan providers: route only models flagged free when the
        # catalog carried that metadata. [] means "none free" (not absent).
        _fm = c.get("free_models")
        _models = _fm if _fm is not None else (c.get("models") or [])
        for m in _models:
            if m in routes:
                import sys as _sys
                print(f"[kyoudai] WARNING: route collision for model {m!r}: "
                      f"{c['name']} shadowed by {routes[m][0]}", file=_sys.stderr)
                continue
            routes[m] = (c["base_url"], key)
    return routes


def apply_connection(kernel, name):
    """Point the live gateway (and frozen-config source) at a saved
    connection. Returns the sanitized connection or an error dict."""
    state = kernel.base
    meta = _load_meta(state)
    entry = meta.get(name)
    if not entry:
        return {"ok": False, "error": "NOT_FOUND"}
    _lock = getattr(kernel, "lock", None)
    if _lock is not None:
        _lock.acquire()
    try:
        if _tasks_in_flight(kernel):
            return {"ok": False, "error": "tasks in flight"}
        key = read_key(state, name) if _key_usable(entry, entry.get("base_url", "")) else None
        gw = kernel.gateway
        gw.base_url = (entry.get("base_url") or "").rstrip("/")
        gw.api_key = key
        gw.provider_name = name
        pulled_all = entry.get("models") or []
        _fm = entry.get("free_models")
        pulled = _fm if _fm is not None else pulled_all
        if pulled:
            gw.models = list(pulled)
        try:
            gw.set_routes(build_routes(state))
        except Exception:  # noqa: BLE001 - routing is additive; primary still works
            pass
        _reset_gateway_breakers(gw)
        cfg = kernel.config.setdefault("models", {})
        cfg["base_url"] = gw.base_url
        cfg["provider"] = name
        if pulled:
            cfg["available"] = list(pulled)
            if cfg.get("primary") not in pulled:
                cfg["primary"] = pulled[0]
            cfg["fallback"] = [m for m in pulled if m != cfg.get("primary")]
        for n, e in meta.items():
            e["active"] = (n == name)
        _save_json(_meta_path(state), meta)
        try:
            kernel.ledger.append("provider.activated", "kernel", name,
                                 {"base_url": gw.base_url, "models": len(pulled),
                                  "primary": cfg.get("primary")})
        except Exception:  # noqa: BLE001 - activation already applied; ledger is best-effort here
            pass
        return {"ok": True, "connection": _sanitize(name, meta[name]),
                "primary": cfg.get("primary")}
    finally:
        if _lock is not None:
            _lock.release()
