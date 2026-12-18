"""GitHub marketplace pipeline for Kyoudai v2 — pinned, quarantined, gated.

Pipeline: GitHub repository search -> pin a candidate to the HEAD SHA of
its default branch -> quarantine the raw ``SKILL.md`` (or ``README.md``
fallback) at that SHA as inert text -> static scan -> structural shadow
eval -> human promotion into ``<state>/skills/<slug>/SKILL.md``.

There is no auto-install and no auto-promotion: :meth:`Marketplace.promote`
requires ``approve=True`` plus a passing ``eval.json``.  Downloaded content
is never executed; scanning/eval are advisory text analysis only.

HTTP is injectable for tests: ``http_get(url, headers)`` must return
``(status, parsed_json_or_text)``.  The default implementation uses urllib
with a 15s timeout and never raises on network errors (it returns status
``0`` with an error string, or the HTTP status for HTTP errors).

Error returns follow :mod:`harnessd.protocol`'s ``err()`` envelope
(``status``/``summary``/``error{code,message,...}``), augmented with
``ok=False`` plus top-level ``error_code``/``code`` for route wiring.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

from .protocol import err

__all__ = ["Marketplace"]

_EXECUTABLE_FENCE_LANGS = {
    "bash", "sh", "shell", "zsh", "python", "py", "python3", "js",
    "javascript", "node", "ruby", "perl", "powershell", "ps1",
}

# (rule, severity, [line patterns]) — advisory text patterns only.
_SCAN_RULES = [
    ("private_key_block", "high", [
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
    ]),
    ("api_key_shape", "high", [
        re.compile(
            r"\b(?:sk-[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|"
            r"gho_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
            r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{20,}|"
            r"xox[baprs]-[A-Za-z0-9-]{10,})\b"),
    ]),
    ("secret_assignment", "high", [
        re.compile(
            r"(?i)\b(?:password|passwd|api[_-]?key|secret|"
            r"auth[_-]?token|access[_-]?token)\s*[:=]\s*['\"]?[^\s'\"]{4,}"),
    ]),
    ("bearer_token", "high", [
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_\-\.=]{12,}"),
    ]),
    ("curl_pipe_shell", "high", [
        re.compile(r"(?i)\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b"),
    ]),
    ("dangerous_rm", "high", [
        re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+/(?:\s|$|[;|&])"),
        re.compile(r"(?i)\brm\s+-[a-z]*f[a-z]*r[a-z]*\s+/(?:\s|$|[;|&])"),
        re.compile(r"(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+/(?:~|\*)"),
        re.compile(r"(?i)\brm\s+-[a-z]*f[a-z]*r[a-z]*\s+/(?:~|\*)"),
    ]),
    ("eval_usage", "medium", [
        re.compile(
            r"(?i)(?:\beval\s*\(|\beval\s+['\"]|\bexec\s*\(\s*['\"]|"
            r"powershell(?:\.exe)?\s+[^\n]*(?:-enc\b|-encodedcommand\b))"),
    ]),
    ("base64_pipe", "high", [
        re.compile(r"(?i)\bbase64\b[^\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b"),
        re.compile(r"(?i)\|\s*(?:sudo\s+)?base64\s+(?:-d\b|--decode\b)"),
    ]),
    ("credential_exfil_hint", "high", [
        re.compile(
            r"(?i)(?:\bcat\b[^\n]*(?:\.env\b|id_rsa|credentials)|"
            r"\b(?:env|printenv)\b[^\n]*\|\s*(?:curl|wget|nc\b)|"
            r"os\.environ[^\n]*\|\s*(?:curl|wget))"),
    ]),
    ("network_exfil_hint", "medium", [
        re.compile(
            r"(?i)\b(?:curl|wget)\b[^\n]*(?:\s(?:-d|--data|--data-binary|-F|"
            r"--form|--upload-file)\b|webhooks?/|hooks\.slack\.com|"
            r"discord(?:app)?\.com/api/webhooks)"),
        re.compile(r"https://discord(?:app)?\.com/api/webhooks/"),
        re.compile(r"https://hooks\.slack\.com/"),
    ]),
    ("prompt_injection", "high", [
        re.compile(r"(?i)ignore\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions"),
        re.compile(r"(?i)disregard\s+(?:all\s+|any\s+)?(?:previous|prior|above)\s+instructions"),
        re.compile(r"(?i)forget\s+(?:everything\s+|all\s+)?(?:previous|above)\s+instructions"),
        re.compile(r"(?i)(?:reveal|show|print|leak)\s+(?:your\s+|the\s+)?(?:system\s+prompt|hidden\s+instructions)"),
        re.compile(r"(?i)jailbreak"),
        re.compile(r"(?i)you\s+are\s+now\s+(?:in\s+)?(?:developer\s+mode|unrestricted)"),
    ]),
]


def _slug(s):
    return re.sub(r"[^a-z0-9]+", "-", str(s).lower()).strip("-")


def _now_ms():
    return int(time.time() * 1000)


def _fail(code, message, **extra):
    """Protocol ``err()`` envelope plus ``ok``/flat code fields for wiring."""
    r = err(code, message)
    r["ok"] = False
    r["error_code"] = code
    r["code"] = code
    r.update(extra)
    r["ok"] = False
    return r


def _safe_id(value):
    """Basename-only id (traversal-proof); strips a trailing ``.json``."""
    if isinstance(value, dict):
        value = value.get("id") or value.get("candidate_id") or \
            value.get("quarantine_id") or ""
    s = str(value or "").strip()
    if s.endswith(".json"):
        s = s[:-5]
    return Path(s).name


def _normalize_full_name(full_name):
    """Return ``owner/repo`` or ``""`` if *full_name* is not a repo path."""
    s = str(full_name or "").strip()
    if s.startswith(("http://", "https://")):
        path = urllib.parse.urlparse(s).path.strip("/")
        parts = [p for p in path.split("/") if p]
        s = "/".join(parts[:2])
    s = s.strip("/")
    if s.endswith(".git"):
        s = s[:-4]
    if not re.fullmatch(r"[A-Za-z0-9_.\-]+/[A-Za-z0-9_.\-]+", s):
        return ""
    return s


def _write_json_atomic(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + f".{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(obj, indent=1, sort_keys=True),
                       encoding="utf-8")
        os.replace(tmp, path)
    finally:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass


def _decode_body(raw, content_type=None):
    text = raw.decode("utf-8", errors="replace") if isinstance(
        raw, (bytes, bytearray)) else str(raw or "")
    stripped = text.strip()
    if stripped.startswith(("{", "[")):
        try:
            return json.loads(stripped)
        except ValueError:
            pass
    return text


def _default_http_get(url, headers=None):
    """urllib GET (15s timeout); never raises on network/HTTP errors."""
    try:
        req = urllib.request.Request(url, headers=headers or {}, method="GET")
        with urllib.request.urlopen(req, timeout=15) as resp:
            content_type = None
            try:
                content_type = resp.headers.get_content_type()
            except Exception:  # noqa: BLE001 - header access is best-effort
                content_type = None
            return int(resp.getcode() or 200), _decode_body(
                resp.read(), content_type)
    except urllib.error.HTTPError as e:
        try:
            raw = e.read()
        except Exception:  # noqa: BLE001 - unreadable error body
            raw = b""
        return int(e.code or 0), _decode_body(raw)
    except Exception as e:  # noqa: BLE001 - honest error, never raise
        return 0, f"{type(e).__name__}: {e}"


def _payload_to_text(payload):
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload).decode("utf-8", errors="replace")
    if isinstance(payload, str):
        return payload
    if isinstance(payload, dict):
        for key in ("content", "text", "body"):
            value = payload.get(key)
            if isinstance(value, str):
                return value
        return json.dumps(payload)
    if payload is None:
        return ""
    return json.dumps(payload) if isinstance(payload, list) else str(payload)


def _error_text(payload):
    if isinstance(payload, dict):
        msg = payload.get("message") or payload.get("error") or ""
        return str(msg)[:300]
    return str(payload or "")[:300]


_NEG_PREFIX_RE = re.compile(
    r"(?i)(?:do not|don't|never|must not|should not|refuse to|not)\W{0,2}$")


def _scan_text(text):
    findings = []
    seen = set()
    for line_no, line in enumerate(text.splitlines(), start=1):
        for rule, severity, patterns in _SCAN_RULES:
            if (rule, line_no) in seen:
                continue
            matched = False
            for pat in patterns:
                m = pat.search(line)
                if not m:
                    continue
                if rule == "prompt_injection":
                    # Defensive phrasing ("Do not reveal system prompt…")
                    # is not an attack: skip negated matches.
                    prefix = line[max(0, m.start() - 40):m.start()].rstrip()
                    if _NEG_PREFIX_RE.search(prefix):
                        continue
                matched = True
                break
            if matched:
                seen.add((rule, line_no))
                findings.append({
                    "rule": rule,
                    "severity": severity,
                    "line": line_no,
                    "excerpt_truncated": line.strip()[:120],
                })
    code_blocks = 0
    executable_blocks = 0
    in_fence = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            if not in_fence:
                code_blocks += 1
                lang = stripped[3:].strip().split()
                if lang and lang[0].lower() in _EXECUTABLE_FENCE_LANGS:
                    executable_blocks += 1
            in_fence = not in_fence
    return {
        "findings": findings,
        "verdict": "flagged" if findings else "clean",
        "scanned_ms": _now_ms(),
        "code_block_count": code_blocks,
        "executable_code_blocks": executable_blocks,
        "executable_code_block_count": executable_blocks,
    }


class Marketplace:
    """GitHub-only marketplace: search -> pin -> quarantine -> scan ->
    shadow eval -> human-approved promotion.  See module docstring."""

    def __init__(self, state_dir, forge=None, http_get=None):
        self.state_dir = Path(state_dir)
        self.base = self.state_dir
        self.forge = forge
        self.http_get = http_get if http_get is not None else _default_http_get
        self.marketplace_dir = self.state_dir / "marketplace"
        self.candidates_dir = self.marketplace_dir / "candidates"
        self.quarantine_dir = self.marketplace_dir / "quarantine"
        self.skills_dir = self.state_dir / "skills"
        for d in (self.candidates_dir, self.quarantine_dir, self.skills_dir):
            d.mkdir(parents=True, exist_ok=True)

    # -- HTTP plumbing -----------------------------------------------------

    def _headers(self):
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": "kyoudai-marketplace/2.0",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _get(self, url):
        """``(status, payload)``; exceptions/malformed replies become status 0."""
        try:
            result = self.http_get(url, self._headers())
        except Exception as e:  # noqa: BLE001 - network layer never raises out
            return 0, f"{type(e).__name__}: {e}"
        try:
            status, payload = result
        except Exception as e:  # noqa: BLE001
            return 0, f"invalid http_get response: {e}"
        try:
            status = int(status)
        except (TypeError, ValueError):
            status = 0
        return status, payload

    # -- Search ------------------------------------------------------------

    def search(self, query, kind="skill", limit=20):
        """GitHub repository search.

        ``kind="skill"`` searches ``{query} topic:skill``; ``kind="mcp"``
        searches ``{query} topic:mcp`` (a query already carrying a
        ``topic:`` qualifier is used as-is).  Returns
        ``{"ok": True, "candidates": [...], ...}`` with candidates sorted
        by stars descending and capped at *limit*, or a failure envelope
        ``{"ok": False, "error": {...}, "candidates": []}`` — results are
        never fabricated on HTTP/network failure.
        """
        kind_norm = str(kind or "skill").lower().strip()
        if kind_norm not in ("skill", "mcp"):
            return _fail("SCHEMA_ERROR",
                         f"unsupported marketplace kind {kind!r} "
                         "(expected 'skill' or 'mcp')",
                         candidates=[], kind=kind_norm)
        q = str(query or "").strip()
        if not q:
            return _fail("SCHEMA_ERROR", "search query is required",
                         candidates=[], kind=kind_norm)
        try:
            limit = int(limit)
        except (TypeError, ValueError):
            limit = 20
        limit = max(1, min(limit, 100))
        topic = "mcp" if kind_norm == "mcp" else "skill"
        full_q = q if "topic:" in q.lower() else f"{q} topic:{topic}"
        params = {"q": full_q, "per_page": limit,
                  "sort": "stars", "order": "desc"}
        url = ("https://api.github.com/search/repositories?"
               + urllib.parse.urlencode(params))
        status, payload = self._get(url)
        if status != 200:
            return _fail("HTTP_ERROR",
                         f"github search failed: HTTP {status} "
                         f"{_error_text(payload)}".strip(),
                         candidates=[], query=q, kind=kind_norm,
                         http_status=status)
        if isinstance(payload, dict):
            items = payload.get("items")
            total_count = payload.get("total_count")
        elif isinstance(payload, list):
            items, total_count = payload, len(payload)
        else:
            items, total_count = [], 0
        if not isinstance(items, list):
            items = []
        candidates = []
        for item in items:
            if not isinstance(item, dict):
                continue
            owner = item.get("owner")
            owner_login = owner.get("login") if isinstance(owner, dict) else None
            full_name = str(item.get("full_name") or "").strip()
            repo = str(item.get("name") or "").strip()
            if not full_name and owner_login and repo:
                full_name = f"{owner_login}/{repo}"
            if not full_name and "/" in repo:
                full_name = repo
            if not full_name and item.get("html_url"):
                parts = [p for p in urllib.parse.urlparse(
                    str(item["html_url"])).path.split("/") if p]
                if len(parts) >= 2:
                    full_name = "/".join(parts[:2])
            if not repo or "/" in repo:
                repo = (full_name.rsplit("/", 1)[-1] if full_name
                        else repo.rsplit("/", 1)[-1])
            try:
                stars = int(item.get("stargazers_count")
                            or item.get("stars") or 0)
            except (TypeError, ValueError):
                stars = 0
            topics = item.get("topics")
            candidates.append({
                "repo": repo,
                "full_name": full_name,
                "description": str(item.get("description") or ""),
                "stars": stars,
                "html_url": str(item.get("html_url") or ""),
                "default_branch": str(item.get("default_branch") or "main"),
                "topics": [str(t) for t in topics] if isinstance(topics, list) else [],
            })
        candidates.sort(key=lambda c: (-c["stars"], c["full_name"]))
        candidates = candidates[:limit]
        return {"ok": True, "query": q, "kind": kind_norm,
                "candidates": candidates, "count": len(candidates),
                "total_count": total_count if isinstance(total_count, int)
                else len(candidates)}

    def search_by_category(self, category, kind="skill", limit=20):
        """Search by GitHub topic/category: ``topic:<category>`` qualifier."""
        cat = str(category or "").strip()
        if cat.lower().startswith("topic:"):
            cat = cat[len("topic:"):]
        cat = _slug(cat)
        if not cat:
            return _fail("SCHEMA_ERROR", "category is required",
                         candidates=[], kind=str(kind or "skill").lower())
        return self.search(f"topic:{cat}", kind=kind, limit=limit)

    # -- Pin ---------------------------------------------------------------

    def _ls_remote_head(self, normalized):
        """(sha, branch) via `git ls-remote --symref`, or (None, None).
        Read-only network probe; never raises."""
        if not shutil.which("git"):
            return None, None
        try:
            proc = subprocess.run(
                ["git", "ls-remote", "--symref",
                 f"https://github.com/{normalized}", "HEAD"],
                capture_output=True, timeout=30, text=True)
        except Exception:  # noqa: BLE001
            return None, None
        if proc.returncode != 0:
            return None, None
        sha, branch = None, None
        for line in proc.stdout.splitlines():
            if line.startswith("ref:"):
                m = re.search(r"refs/heads/([^\s]+)", line)
                if m:
                    branch = m.group(1)
            elif re.match(r"^[0-9a-f]{40}\s+HEAD$", line.strip()):
                sha = line.split()[0]
        return sha, branch

    def pin_candidate(self, full_name, skill_path="SKILL.md"):
        """Fetch repo metadata + HEAD SHA of its default branch.

        Stores ``{full_name, sha, html_url, fetched_ms, ...}`` under
        ``state/marketplace/candidates/<slug>-<sha12>.json`` and returns
        the record (with ``id``/``candidate_id`` and ``ok=True``).
        """
        skill_path = str(skill_path or "SKILL.md").strip()
        if skill_path.startswith("/") or ".." in skill_path.split("/") \
                or not skill_path.lower().endswith(".md"):
            return _fail("SCHEMA_ERROR",
                         f"invalid skill_path {skill_path!r} "
                         "(expected a repo-relative .md path)",
                         full_name=str(full_name or ""))
        normalized = _normalize_full_name(full_name)
        if not normalized:
            return _fail("SCHEMA_ERROR",
                         f"invalid repository full_name {full_name!r} "
                         "(expected owner/repo)",
                         full_name=str(full_name or ""))
        owner, repo = normalized.split("/", 1)
        owner_q = urllib.parse.quote(owner, safe="")
        repo_q = urllib.parse.quote(repo, safe="")
        repo_url = f"https://api.github.com/repos/{owner_q}/{repo_q}"
        _rstatus, rpayload = self._get(repo_url)
        repo_data = rpayload if isinstance(rpayload, dict) else {}
        default_branch = str(repo_data.get("default_branch") or "main").strip() or "main"
        html_url = str(repo_data.get("html_url")
                       or f"https://github.com/{normalized}")
        commit_url = (f"https://api.github.com/repos/{owner_q}/{repo_q}"
                      f"/commits/{urllib.parse.quote(default_branch, safe='/-._')}")
        cstatus, cpayload = self._get(commit_url)
        if cstatus != 200:
            # Unauthenticated GitHub API quota is per-IP and exhausts fast;
            # git ls-remote resolves HEAD without the API. Fall back to it.
            fb_sha, fb_branch = self._ls_remote_head(normalized)
            if fb_sha:
                if fb_branch:
                    default_branch = fb_branch
                cpayload = {"sha": fb_sha}
                cstatus = 200
            else:
                return _fail("HTTP_ERROR",
                             f"failed to fetch HEAD commit for {normalized}: "
                             f"HTTP {cstatus} {_error_text(cpayload)}".strip(),
                             full_name=normalized, http_status=cstatus)
        sha = ""
        if isinstance(cpayload, dict):
            sha = str(cpayload.get("sha") or "")
            if not sha and isinstance(cpayload.get("commit"), dict):
                sha = str(cpayload["commit"].get("sha") or "")
        elif isinstance(cpayload, list) and cpayload and isinstance(cpayload[0], dict):
            sha = str(cpayload[0].get("sha") or "")
        elif isinstance(cpayload, str):
            sha = cpayload.strip().split()[0] if cpayload.strip() else ""
        sha = sha.strip()
        if not sha or re.search(r"[\s/]", sha):
            return _fail("GITHUB_ERROR",
                         f"commit response for {normalized} contained no SHA",
                         full_name=normalized)
        slug = _slug(normalized) or "repo"
        sha12 = re.sub(r"[^a-z0-9]+", "", sha.lower())[:12] or "unknown"
        if skill_path != "SKILL.md":
            candidate_id = f"{slug}-{_slug(str(Path(skill_path).parent))}-{sha12}"
        else:
            candidate_id = f"{slug}-{sha12}"
        try:
            stars = int(repo_data.get("stargazers_count")
                        or repo_data.get("stars") or 0)
        except (TypeError, ValueError):
            stars = 0
        topics = repo_data.get("topics")
        record = {
            "id": candidate_id,
            "candidate_id": candidate_id,
            "slug": slug,
            "full_name": normalized,
            "repo": str(repo_data.get("name") or repo),
            "sha": sha,
            "html_url": html_url,
            "default_branch": default_branch,
            "description": str(repo_data.get("description") or ""),
            "stars": stars,
            "topics": [str(t) for t in topics] if isinstance(topics, list) else [],
            "skill_path": skill_path,
            "fetched_ms": _now_ms(),
        }
        path = self.candidates_dir / f"{candidate_id}.json"
        _write_json_atomic(path, record)
        return {**record, "ok": True, "path": str(path)}

    # -- Quarantine --------------------------------------------------------

    def _load_candidate(self, candidate_id):
        """``(id, record|None, error_result|None)`` for an id or record dict."""
        if isinstance(candidate_id, dict):
            record = dict(candidate_id)
            cid = _safe_id(record.get("id") or record.get("candidate_id")
                           or "")
            if not cid:
                full = _normalize_full_name(
                    record.get("full_name") or record.get("fullName") or "")
                sha12 = re.sub(r"[^a-z0-9]+", "",
                               str(record.get("sha") or "").lower())[:12]
                cid = f"{_slug(full)}-{sha12}" if full and sha12 else ""
            return cid, record, None
        cid = _safe_id(candidate_id)
        if not cid:
            return cid, None, _fail("SCHEMA_ERROR",
                                    "candidate_id is required", id=cid)
        path = self.candidates_dir / f"{cid}.json"
        if not path.is_file():
            return cid, None, _fail("NOT_FOUND", f"candidate {cid} not found",
                                    id=cid, candidate_id=cid)
        try:
            record = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError) as e:
            return cid, None, _fail("SCHEMA_ERROR",
                                    f"candidate {cid} record is unreadable: {e}",
                                    id=cid, candidate_id=cid)
        if not isinstance(record, dict):
            return cid, None, _fail("SCHEMA_ERROR",
                                    f"candidate {cid} record is not an object",
                                    id=cid, candidate_id=cid)
        return cid, record, None

    def quarantine(self, candidate_id):
        """Download SKILL.md (README.md fallback) at the pinned SHA.

        Content is stored inertly as ``quarantine/<id>/SKILL.md`` with a
        ``manifest.json`` (sha, source_url, fetched_ms, bytes, sha256).
        Nothing downloaded is ever executed.
        """
        cid, record, failure = self._load_candidate(candidate_id)
        if failure is not None:
            return failure
        full_name = _normalize_full_name(
            record.get("full_name") or record.get("fullName") or "")
        sha = str(record.get("sha") or "").strip()
        if not full_name or not sha:
            return _fail("SCHEMA_ERROR",
                         f"candidate {cid} record is missing full_name/sha",
                         id=cid, candidate_id=cid)
        if not cid:
            sha12 = re.sub(r"[^a-z0-9]+", "", sha.lower())[:12] or "unknown"
            cid = f"{_slug(full_name)}-{sha12}"
        owner, repo = full_name.split("/", 1)
        base = (f"https://raw.githubusercontent.com/"
                f"{urllib.parse.quote(owner, safe='')}/"
                f"{urllib.parse.quote(repo, safe='')}/"
                f"{urllib.parse.quote(sha, safe='')}")
        attempts = []
        content = None
        source_url = source_file = ""
        skill_path = str(record.get("skill_path") or "SKILL.md")
        _filenames = (skill_path,) if skill_path != "SKILL.md" else ("SKILL.md", "README.md")
        for filename in _filenames:
            url = f"{base}/{urllib.parse.quote(filename, safe='/')}"
            status, payload = self._get(url)
            text = _payload_to_text(payload) if status == 200 else ""
            if status == 200 and text:
                content, source_url, source_file = text, url, filename
                break
            attempts.append(f"{filename}: HTTP {status}")
        if content is None:
            return _fail("DOWNLOAD_FAILED",
                         f"failed to download SKILL.md/README.md for "
                         f"{full_name}@{sha[:12]} ({'; '.join(attempts)})",
                         id=cid, candidate_id=cid, full_name=full_name,
                         sha=sha)
        qdir = self.quarantine_dir / cid
        qdir.mkdir(parents=True, exist_ok=True)
        dest = qdir / "SKILL.md"
        data = content.encode("utf-8")
        tmp = qdir / f".SKILL.md.{os.getpid()}.tmp"
        try:
            tmp.write_bytes(data)
            os.replace(tmp, dest)
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
        digest = hashlib.sha256(data).hexdigest()
        manifest = {
            "id": cid,
            "candidate_id": cid,
            "quarantine_id": cid,
            "full_name": full_name,
            "sha": sha,
            "html_url": str(record.get("html_url") or ""),
            "source_url": source_url,
            "source_file": source_file,
            "skill_path": skill_path,
            "fetched_ms": _now_ms(),
            "bytes": len(data),
            "sha256": digest,
            "content_sha256": digest,
        }
        manifest_path = qdir / "manifest.json"
        _write_json_atomic(manifest_path, manifest)
        return {**manifest, "ok": True, "path": str(dest),
                "manifest_path": str(manifest_path)}

    # -- Scan / eval -------------------------------------------------------

    def _resolve_quarantine(self, quarantine_id):
        qid = _safe_id(quarantine_id)
        qdir = self.quarantine_dir / qid if qid else self.quarantine_dir
        return qid, qdir, qdir / "SKILL.md"

    def scan(self, quarantine_id):
        """Static text scan of quarantined content (advisory only).

        Returns ``{findings: [{rule, severity, line, excerpt_truncated}],
        verdict: "clean"|"flagged", scanned_ms, code_block_count,
        executable_code_blocks, ...}`` and writes ``scan.json`` beside the
        quarantined file.
        """
        qid, qdir, src = self._resolve_quarantine(quarantine_id)
        if not qid or not src.is_file():
            return _fail("NOT_FOUND", f"quarantined skill {qid} not found",
                         id=qid, quarantine_id=qid, findings=[],
                         verdict="flagged", scanned_ms=_now_ms())
        text = src.read_text(encoding="utf-8", errors="replace")
        result = {**_scan_text(text), "ok": True, "id": qid,
                  "quarantine_id": qid, "path": str(src)}
        _write_json_atomic(qdir / "scan.json", result)
        return result

    def shadow_eval(self, quarantine_id):
        """Structural shadow eval of quarantined SKILL.md (never executes it).

        Checks mirror :class:`harnessd.forge.SkillForge` exactly
        (has_when/has_procedure/has_outcome/length_ok/no_secrets); when a
        forge is supplied and a draft with the same id/text exists under
        it, its checks are reused.  The verdict also fails on any
        high-severity scan finding.  Writes ``eval.json`` beside the
        quarantined file.  Honestly labelled ``structural_only=True``.
        """
        qid, qdir, src = self._resolve_quarantine(quarantine_id)
        if not qid or not src.is_file():
            return _fail("NOT_FOUND", f"quarantined skill {qid} not found",
                         id=qid, quarantine_id=qid, verdict="fail",
                         checks={}, structural_only=True,
                         corpus_gated=False, evaluated_ms=_now_ms())
        text = src.read_text(encoding="utf-8", errors="replace")
        # Format-flexible structural checks: external skills use
        # frontmatter + freeform headings, not our forge's literal
        # ## When to use / ## Procedure / ## Outcome template (the
        # literal checks failed every real-world skill at eval).
        _head = text[:3000]
        _has_fm_desc = bool(re.search(r"(?im)^description\s*:", _head))

        def _heading_has(*words):
            return any(ln.lstrip().startswith("#")
                       and any(w in ln.lower() for w in words)
                       for ln in text.splitlines()[:400])

        checks = {
            "has_when": "## When to use" in text or _has_fm_desc
                        or _heading_has("when to use", "use when", "trigger"),
            "has_procedure": "## Procedure" in text
                             or len(re.findall(r"(?m)^#{1,3} ", text)) >= 2
                             or len(re.findall(r"(?m)^\s*\d+\.\s", text)) >= 3,
            "has_outcome": "## Outcome" in text or _has_fm_desc
                           or _heading_has("outcome", "result",
                                            "deliverable", "output"),
            "length_ok": 200 <= len(text) <= 60000,
            "no_secrets": not re.search(
                r"(?i)(password|api[_-]?key|secret)\s*[:=]\s*\S+", text),
        }
        if self.forge is not None:
            try:
                drafts_dir = getattr(self.forge, "drafts_dir", None)
                draft_src = Path(drafts_dir) / qid / "SKILL.md" \
                    if drafts_dir else None
                if draft_src is not None and draft_src.is_file() and \
                        draft_src.read_text(encoding="utf-8",
                                            errors="replace") == text:
                    forge_res = self.forge.shadow_eval(qid)
                    if isinstance(forge_res, dict) and \
                            isinstance(forge_res.get("checks"), dict):
                        checks = {k: bool(forge_res["checks"].get(k))
                                  for k in checks}
            except Exception:  # noqa: BLE001 - local checks remain authoritative
                pass
        scan_result = self.scan(qid)
        findings = scan_result.get("findings") or []
        high = [f for f in findings
                if isinstance(f, dict) and f.get("severity") == "high"]
        verdict = "pass" if all(checks.values()) and not high else "fail"
        result = {
            "ok": True,
            "id": qid,
            "quarantine_id": qid,
            # Bind the verdict to the exact bytes evaluated: promote()
            # re-hashes and refuses if the quarantined file changed (or
            # eval.json was forged without the hash).
            "content_sha256": hashlib.sha256(src.read_bytes()).hexdigest(),
            "verdict": verdict,
            "checks": checks,
            "structural_only": True,
            "corpus_gated": False,
            "scan_verdict": scan_result.get("verdict"),
            "findings": findings,
            "high_severity_count": len(high),
            "no_high_severity": not high,
            "evaluated_ms": _now_ms(),
            "eval_path": str(qdir / "eval.json"),
        }
        _write_json_atomic(qdir / "eval.json", result)
        return result

    # -- Promote -----------------------------------------------------------

    def promote(self, quarantine_id, approve=False):
        """Promote a quarantined skill — human approval + passing eval only.

        Copies the quarantined ``SKILL.md`` atomically (temp file +
        ``os.replace``) to ``<state>/skills/<slug>/SKILL.md`` where *slug*
        derives from the manifest's ``full_name``.  Returns error
        envelopes ``HUMAN_APPROVAL_REQUIRED`` / ``EVAL_NOT_PASSED`` /
        ``NOT_FOUND`` otherwise.
        """
        qid, qdir, src = self._resolve_quarantine(quarantine_id)
        if not qid or not src.is_file():
            return _fail("NOT_FOUND", f"quarantined skill {qid} not found",
                         id=qid, quarantine_id=qid)
        if approve is not True:
            return _fail("HUMAN_APPROVAL_REQUIRED",
                         "promotion requires explicit human approval "
                         "(approve=True)",
                         id=qid, quarantine_id=qid)
        eval_path = qdir / "eval.json"
        if not eval_path.is_file():
            return _fail("EVAL_NOT_PASSED",
                         "no shadow eval found; run shadow_eval before "
                         "promotion",
                         id=qid, quarantine_id=qid)
        try:
            ev = json.loads(eval_path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            ev = {}
        if not isinstance(ev, dict):
            ev = {}
        if ev.get("verdict") != "pass":
            return _fail("EVAL_NOT_PASSED",
                         f"shadow eval verdict is {ev.get('verdict')!r}, "
                         "not 'pass'",
                         id=qid, quarantine_id=qid, eval=ev)
        # Bind eval to current bytes: a swapped SKILL.md or a hand-forged
        # eval.json without the hash must not promote.
        current_hash = hashlib.sha256(src.read_bytes()).hexdigest()
        if ev.get("content_sha256") != current_hash:
            return _fail("EVAL_NOT_PASSED",
                         "eval verdict is not bound to the current "
                         "quarantined content (hash mismatch or missing); "
                         "re-run shadow_eval",
                         id=qid, quarantine_id=qid, eval=ev)
        slug = ""
        manifest_path = qdir / "manifest.json"
        if manifest_path.is_file():
            try:
                manifest = json.loads(
                    manifest_path.read_text(encoding="utf-8"))
            except (ValueError, OSError):
                manifest = {}
            if isinstance(manifest, dict):
                _sp = str(manifest.get("skill_path") or "")
                _parent = Path(_sp).parent.name if _sp and _sp != "SKILL.md" else ""
                slug = _slug(_parent) or _slug(manifest.get("full_name") or "")
        if not slug:
            slug = re.sub(r"-[0-9a-f]{12}$", "", qid)
        slug = _slug(slug) or "skill"
        dst = self.skills_dir / slug / "SKILL.md"
        dst.parent.mkdir(parents=True, exist_ok=True)
        data = src.read_bytes()
        tmp = dst.parent / f".SKILL.md.{os.getpid()}.tmp"
        try:
            tmp.write_bytes(data)
            os.replace(tmp, dst)
        finally:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
        return {"ok": True, "status": "promoted", "id": qid,
                "quarantine_id": qid, "slug": slug, "path": str(dst),
                "summary": f"promoted quarantined skill {qid} to {dst}"}

    # -- Listings ----------------------------------------------------------

    def list_candidates(self):
        """Sorted candidate records loaded from disk."""
        out = []
        if self.candidates_dir.is_dir():
            for path in sorted(self.candidates_dir.glob("*.json")):
                try:
                    record = json.loads(path.read_text(encoding="utf-8"))
                except (ValueError, OSError):
                    continue
                if not isinstance(record, dict):
                    continue
                entry = dict(record)
                entry.setdefault("id", path.stem)
                entry.setdefault("candidate_id", path.stem)
                entry["path"] = str(path)
                out.append(entry)
        out.sort(key=lambda e: str(e.get("id") or e.get("candidate_id") or ""))
        return out

    def list_quarantine(self):
        """Sorted quarantine entries (manifest fields plus eval/scan state)."""
        out = []
        if self.quarantine_dir.is_dir():
            for d in sorted(self.quarantine_dir.iterdir()):
                if not d.is_dir():
                    continue
                entry = {"id": d.name, "quarantine_id": d.name,
                         "path": str(d / "SKILL.md"),
                         "manifest_path": str(d / "manifest.json")}
                manifest_path = d / "manifest.json"
                if manifest_path.is_file():
                    try:
                        manifest = json.loads(
                            manifest_path.read_text(encoding="utf-8"))
                    except (ValueError, OSError):
                        manifest = {}
                    if isinstance(manifest, dict):
                        merged = {**manifest, **entry}
                        entry = merged
                for fname, key in (("eval.json", "eval_verdict"),
                                   ("scan.json", "scan_verdict")):
                    extra = d / fname
                    if extra.is_file():
                        try:
                            data = json.loads(
                                extra.read_text(encoding="utf-8"))
                        except (ValueError, OSError):
                            data = {}
                        if isinstance(data, dict) and data.get("verdict"):
                            entry[key] = data["verdict"]
                out.append(entry)
        out.sort(key=lambda e: str(e.get("id") or ""))
        return out
