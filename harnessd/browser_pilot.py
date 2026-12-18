"""BrowserProxyPilot — Kyoudai's browser transport (our browser server).

Refs are epoch-scoped (epoch = hash of query/url); opening a stale/unknown
ref fails closed. Page text is DATA: credential-shaped strings are masked
before they reach the model, history, or ledger. A lease gate lets the
user take over the browser instantly (LEASE_HELD).
"""
import hashlib
import json
import re
import time
import urllib.parse
import urllib.request

from .protocol import err, ok

_REDACT = [
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
     "[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{8,}"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{8,}"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{8,}"), "[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"), "[REDACTED]"),
    (re.compile(r"(?i)\b(password|passwd|pwd|api[_-]?key|secret|access[_-]?token|authorization)\b(\s*[:=]\s*)\S+"),
     r"\1\2[REDACTED]"),
    (re.compile(r"Bearer\s+[A-Za-z0-9._\-]+"), "Bearer [REDACTED]"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "[email]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[number]"),
]


def redact_text(s):
    out = str(s or "")
    for pat, repl in _REDACT:
        out = pat.sub(repl, out)
    return out


def _urllib_fetch_json(base_url, path, timeout=30):
    with urllib.request.urlopen(base_url.rstrip("/") + path, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def _urllib_post_json_path(base_url, path, payload, timeout=30):
    req = urllib.request.Request(
        base_url.rstrip("/") + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8"))


def _urllib_post_json(base_url, payload):
    return _urllib_post_json_path(base_url, "/api/agent-cursor", payload, timeout=2)


def _action_error(out):
    """Map a browser-server action error payload to a pilot err()."""
    e = out.get("error") if isinstance(out, dict) else None
    if isinstance(e, dict):
        return err(str(e.get("code") or "ACTION_ERROR"),
                   str(e.get("message") or "browser action failed"))
    return err("ACTION_ERROR", str(e or "browser action failed"))


class BrowserProxyPilot:
    def __init__(self, base_url="http://127.0.0.1:7613", fetch_json=None,
                 cursor_post=None, post_json=None):
        self.base_url = base_url
        self._fetch = fetch_json or (lambda path, timeout=30: _urllib_fetch_json(self.base_url, path, timeout=timeout))
        if cursor_post is not None:
            self._cursor_post = cursor_post
        elif fetch_json is None:
            self._cursor_post = lambda payload: _urllib_post_json(self.base_url, payload)
        else:
            self._cursor_post = None
        if post_json is not None:
            self._post = post_json
        elif fetch_json is None:
            self._post = lambda path, payload: _urllib_post_json_path(
                self.base_url, path, payload)
        else:
            self._post = None
        self._refs = {}
        self._elem_refs = {}
        self._epochs = {}
        self._current_epoch = None
        self._lease = None

    # -- lease / takeover -------------------------------------------------------
    def acquire_lease(self, owner="kyoudai", ttl_ms=120_000, force=False):
        now = int(time.time() * 1000)
        cur = self._lease
        if cur and cur.get("owner") not in (None, owner) and cur.get("expires_ms", 0) > now and not force:
            return None
        self._lease = {"owner": owner, "expires_ms": now + int(ttl_ms)}
        return dict(self._lease)

    def release_lease(self, owner="kyoudai"):
        if self._lease and self._lease.get("owner") == owner:
            self._lease = None
            return True
        return False

    def takeover(self, owner="user"):
        return self.acquire_lease(owner, force=True)

    def lease(self):
        if self._lease and self._lease.get("expires_ms", 0) <= int(time.time() * 1000):
            self._lease = None
        return dict(self._lease) if self._lease else None

    def _notify_cursor(self, action, href, label):
        if not self._cursor_post or not href:
            return
        try:
            self._cursor_post({"action": action, "target": {"href": href}, "label": label or ""})
        except Exception:  # noqa: BLE001 - presence is best-effort, never fatal
            pass

    def _mint(self, epoch, urls):
        refs = []
        # Replace (not extend) the epoch bucket: re-running the same
        # query with fewer results must not leave dropped refs openable.
        old = self._epochs.pop(epoch, set())
        for stale in old:
            self._refs.pop(stale, None)
        for _stale in [k for k in self._elem_refs if k.startswith(epoch + ":")]:
            self._elem_refs.pop(_stale, None)
        bucket = set()
        self._epochs[epoch] = bucket
        for i, u in enumerate(urls):
            ref = f"{epoch}:{i}"
            self._refs[ref] = u
            bucket.add(ref)
            refs.append(ref)
        # Bound growth: retain only the 5 most recent epochs.
        while len(self._epochs) > 5:
            oldest = next(iter(self._epochs))
            for stale in self._epochs.pop(oldest):
                self._refs.pop(stale, None)
        return refs

    def _fetch_t(self, path, timeout=None):
        if timeout is None:
            return self._fetch(path)
        try:
            return self._fetch(path, timeout=timeout)
        except TypeError:
            return self._fetch(path)

    @staticmethod
    def _clamp_timeout(v):
        try:
            t = int(v)
        except (TypeError, ValueError):
            return None
        return t if 2 <= t <= 30 else None

    def search(self, query, engine="duckduckgo", timeout=None):
        params = {"q": query, "engine": engine}
        if timeout is not None:
            params["timeout"] = timeout
        data = self._fetch_t("/api/search?" + urllib.parse.urlencode(params), timeout)
        results = data.get("results") or []
        epoch = hashlib.sha256(f"{engine}:{query}".encode()).hexdigest()[:8]
        refs = self._mint(epoch, [r["url"] for r in results])
        self._current_epoch = epoch
        listing = [{"ref": ref, "title": redact_text(r.get("title", "")),
                    "url": r["url"], "snippet": redact_text(r.get("snippet", ""))}
                   for ref, r in zip(refs, results)]
        return {"epoch": epoch, "query": query, "results": listing}

    def _mint_elems(self, epoch, page_url, interactive):
        """Pilot refs for server interactive elements (form controls).
        Server refs look like "e3"; pilot refs are "epoch:e3" so the
        epoch-staleness check in open_ref applies unchanged."""
        mapping = {}
        for e in interactive or []:
            sref = e.get("ref")
            if not sref:
                continue
            pref = f"{epoch}:{sref}"
            self._elem_refs[pref] = {
                "url": page_url, "server_ref": sref,
                "kind": e.get("kind", ""), "name": e.get("name", ""),
                "type": e.get("type", ""), "label": e.get("label", ""),
            }
            mapping[sref] = pref
        return mapping

    def _resolve_elem(self, ref):
        if isinstance(ref, str) and ":" in ref \
                and ref.rsplit(":", 1)[0] != self._current_epoch:
            return None
        return self._elem_refs.get(ref)

    def _page_from_data(self, data):
        if data.get("error"):
            return {"error": data["error"]}
        final_url = data.get("url") or ""
        epoch = hashlib.sha256(final_url.encode()).hexdigest()[:8]
        links = data.get("links") or []
        refs = self._mint(epoch, [l["url"] for l in links])
        self._current_epoch = epoch
        sobs = data.get("observation") or {}
        text_len = len(data.get("text") or "")
        partiality = "truncated" if text_len >= 6000 else ("complete" if data.get("framable") else "partial")
        raw_interactive = sobs.get("interactive") or []
        elem_map = self._mint_elems(epoch, final_url, raw_interactive)
        interactive = []
        for e in raw_interactive:
            entry = dict(e)
            if e.get("ref") in elem_map:
                entry["ref"] = elem_map[e["ref"]]
            interactive.append(entry)
        observation = {
            "partiality": partiality,
            "opaque_regions": (sobs.get("opaque_regions") or []) + ([] if data.get("framable") else ["copied-page"]),
            "headings": (sobs.get("headings") or [])[:10],
            "interactive": interactive[:30],
            "counts": sobs.get("counts") or {},
        }
        return {"epoch": epoch, "url": final_url,
                "title": redact_text(data.get("title") or ""),
                "observation": observation,
                "text": redact_text(data.get("text") or "")[:6000],
                "links": [{"ref": ref, "text": redact_text(l.get("text", "")), "url": l["url"]}
                          for ref, l in zip(refs, links)][:30]}

    def read(self, url, timeout=None):
        params = {"url": url}
        if timeout is not None:
            params["timeout"] = timeout
        data = self._fetch_t("/api/read?" + urllib.parse.urlencode(params), timeout)
        return self._page_from_data(data)

    def open_ref(self, ref):
        # Fail closed on stale epochs: refs from superseded searches/pages
        # are not actionable (docstring contract). Current epoch only.
        if isinstance(ref, str) and ":" in ref \
                and ref.rsplit(":", 1)[0] != self._current_epoch:
            return None
        url = self._refs.get(ref)
        return self.read(url) if url else None

    def dispatch(self, tool, args):
        try:
            held = self.lease()
            if held and held.get("owner") not in (None, "kyoudai"):
                return err("LEASE_HELD", f"browser controlled by {held.get('owner')} (takeover)", safe_retry=True)
            if not held:
                self.acquire_lease("kyoudai")
            if tool == "browser_search":
                q = args.get("query")
                if not isinstance(q, str) or not q.strip():
                    return err("SCHEMA_ERROR", "browser_search requires string query")
                out = self.search(q, timeout=self._clamp_timeout(args.get("timeout_s")))
                if out["results"]:
                    self._notify_cursor("hover", out["results"][0]["url"], out["results"][0].get("title", ""))
                res = ok(f"found {len(out['results'])} results for {q!r} (epoch {out['epoch']})",
                         next_actions=["browser_open with a ref, e.g. " +
                                       (out["results"][0]["ref"] if out["results"] else "none")])
                res["results"] = out["results"]
                res["epoch"] = out["epoch"]
                return res
            if tool == "browser_open":
                ref = args.get("ref")
                page = self.open_ref(ref) if isinstance(ref, str) else None
                if page is None:
                    return err("REF_NOT_FOUND", f"unknown or stale ref {ref!r}; search again", safe_retry=True)
                if page.get("error"):
                    return err("FETCH_ERROR", str(page["error"]))
                self._notify_cursor("click", page["url"], page.get("title", ""))
                res = ok(f"opened {page['url']} — {page['title']}",
                         next_actions=["browser_read is already included below"])
                res.update(page)
                return res
            if tool == "browser_read":
                url = args.get("url")
                if not isinstance(url, str) or not url:
                    return err("SCHEMA_ERROR", "browser_read requires url string")
                page = self.read(url, timeout=self._clamp_timeout(args.get("timeout_s")))
                if page.get("error"):
                    return err("FETCH_ERROR", str(page["error"]))
                self._notify_cursor("hover", page["url"], page.get("title", ""))
                res = ok(f"read {page['title'] or page['url']}")
                res.update(page)
                return res
            if tool == "browser_fill":
                ref = args.get("ref")
                value = args.get("value")
                if not isinstance(ref, str) or not isinstance(value, str):
                    return err("SCHEMA_ERROR", "browser_fill requires string ref and value")
                desc = self._resolve_elem(ref)
                if desc is None:
                    return err("REF_NOT_FOUND", f"unknown or stale ref {ref!r}; read the page again", safe_retry=True)
                if self._post is None:
                    return err("UNAVAILABLE", "browser post transport not configured")
                try:
                    out = self._post("/api/fill", {"url": desc["url"],
                                                   "ref": desc["server_ref"],
                                                   "value": value})
                except Exception as e:  # noqa: BLE001
                    return err("FETCH_ERROR", str(e)[:200])
                if isinstance(out, dict) and out.get("error"):
                    return _action_error(out)
                self._notify_cursor("hover", desc["url"], desc.get("name", ""))
                res = ok(f"filled {out.get('name') or desc.get('name') or ref} "
                         f"({out.get('type') or desc.get('type') or ''})")
                res["ref"] = ref
                return res
            if tool == "browser_click":
                ref = args.get("ref")
                if not isinstance(ref, str) or not ref:
                    return err("SCHEMA_ERROR", "browser_click requires string ref")
                if ref in self._refs:
                    page = self.open_ref(ref)
                    if page is None:
                        return err("REF_NOT_FOUND", f"unknown or stale ref {ref!r}; search again", safe_retry=True)
                    if page.get("error"):
                        return err("FETCH_ERROR", str(page["error"]))
                    self._notify_cursor("click", page["url"], page.get("title", ""))
                    res = ok(f"clicked -> {page['url']} — {page['title']}",
                             next_actions=["browser_read is already included below"])
                    res.update(page)
                    return res
                desc = self._resolve_elem(ref)
                if desc is None:
                    return err("REF_NOT_FOUND", f"unknown or stale ref {ref!r}; read the page again", safe_retry=True)
                if self._post is None:
                    return err("UNAVAILABLE", "browser post transport not configured")
                try:
                    out = self._post("/api/click", {"url": desc["url"],
                                                    "ref": desc["server_ref"]})
                except Exception as e:  # noqa: BLE001
                    return err("FETCH_ERROR", str(e)[:200])
                if isinstance(out, dict) and out.get("error"):
                    return _action_error(out)
                page = self._page_from_data(out)
                if page.get("error"):
                    return err("FETCH_ERROR", str(page["error"]))
                self._notify_cursor("click", page["url"], page.get("title", ""))
                res = ok(f"clicked -> {page['url']} — {page['title']}",
                         next_actions=["browser_read is already included below"])
                res.update(page)
                return res
            return err("UNKNOWN_TOOL", f"unknown browser tool {tool!r}")
        except Exception as e:  # noqa: BLE001 - pilot never raises into kernel
            return err("BROWSER_ERROR", str(e))
