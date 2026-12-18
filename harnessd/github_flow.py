"""GitHub-native workflow for Kyoudai v2: issue -> task, branch/worktree -> PR, CI status.

Safety contract (enforced by construction, verified by hermetic tests):

* Every subprocess call is an argv list passed to ``subprocess.run`` --
  never a shell, so titles/bodies/messages containing shell metachars
  (``; rm -rf ...``, ``$(...)``, backticks) travel as single argv
  elements and cannot break out.
* Every call carries a timeout (default 60s).
* Honest errors when ``gh`` is missing, unauthenticated, or the cwd is
  not a git repository: methods return error dicts, they never raise
  on subprocess failure, and they never fabricate state.
* No force-push, ever. No merging, ever: this module pushes a branch
  and opens a pull request; merging stays a human step.
* Captured gh/git output is sanitized of token-shaped strings before
  it is stored in any returned dict, so credentials never leak into
  summaries, errors, or logs built from these results.

Runner protocol: ``runner(argv, cwd, timeout) -> (rc, stdout, stderr)``.
The default runner is ``subprocess.run`` with captured text output.
Tests inject a fake runner and stay hermetic (no subprocess at all).

Return shapes:

* ``probe`` always returns its measured shape
  ``{ok, status, summary, gh_present, authed, repo, repo_owner,
  repo_name, current_branch, pr_create_supports_json,
  pr_checks_supports_json, error, error_code, ...}`` where ``error``
  is a sanitized string or ``None``.
* Every other method returns protocol-style envelopes (see
  ``harnessd/protocol.py``): success is
  ``{ok: True, status: "ok", summary, error: None, error_code: None,
  next_actions, artifacts, ...fields}`` and failure is
  ``{ok: False, status: "error", summary, error: {code, message,
  safe_retry, stop_condition}, error_code, code, message,
  next_actions: [], artifacts: [], ...fields}``.

gh version note: ``gh pr create`` has no ``--json`` flag on older
releases (including the 2.45 measured on the dev machine), and
``gh pr checks --json`` is likewise absent there. ``probe`` discovers
support via ``--help``; ``open_pr`` uses ``--json`` only when probe
measured support and otherwise parses the PR URL from plain stdout
(which works on every version); ``ci_status`` tries ``--json`` and
falls back to parsing the text table.
"""
import json
import re
import subprocess

__all__ = ["GitHubFlow", "validate_branch_name", "sanitize"]


# --------------------------------------------------------------------------
# Sanitization: token-shaped strings never survive into a returned dict.
# --------------------------------------------------------------------------

def sanitize(text):
    """Replace token-shaped substrings with ``***``. Never raises."""
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    s = str(text)
    # Credential assignments first (keeps the key name, drops the value).
    s = re.sub(
        r"(?i)\b(api[_-]?key|access[_-]?token|auth[_-]?token|password|passwd|secret|token)"
        r"(\s*[:=]\s*)\S+",
        r"\1\2***",
        s,
    )
    s = re.sub(r"(?i)\bBearer\s+[A-Za-z0-9._\-~+/]+={0,2}", "Bearer ***", s)
    s = re.sub(r"x-access-token:[^@\s/]+@", "x-access-token:***@", s)
    # GitHub tokens (incl. the masked ``gho_****`` form from auth status).
    s = re.sub(r"gh[pousr]_[A-Za-z0-9_*]{8,}", "***", s)
    s = re.sub(r"github_pat_[A-Za-z0-9_]{8,}", "***", s)
    s = re.sub(r"sk-[A-Za-z0-9_\-]{16,}", "***", s)
    s = re.sub(r"AKIA[0-9A-Z]{16}", "***", s)
    return s


def _first_line(text, limit=300):
    """First non-empty line of *text*, sanitized and truncated."""
    s = sanitize(text or "").strip()
    for line in s.splitlines():
        if line.strip():
            return line.strip()[:limit]
    return ""


# --------------------------------------------------------------------------
# Protocol envelopes (mirrors harnessd/protocol.py ok/err, plus ``ok``).
# --------------------------------------------------------------------------

def _ok(summary, next_actions=None, artifacts=None, **extra):
    out = {
        "ok": True,
        "status": "ok",
        "summary": sanitize(str(summary)),
        "error": None,
        "error_code": None,
        "code": None,
        "next_actions": list(next_actions or []),
        "artifacts": list(artifacts or []),
    }
    out.update(extra)
    return out


def _fail(code, message, safe_retry=False, **extra):
    msg = sanitize(str(message))[:1000]
    out = {
        "ok": False,
        "status": "error",
        "summary": msg,
        "error": {
            "code": str(code),
            "message": msg,
            "safe_retry": bool(safe_retry),
            "stop_condition": None,
        },
        "error_code": str(code),
        "code": str(code),
        "message": msg,
        "next_actions": [],
        "artifacts": [],
    }
    out.update(extra)
    return out


# --------------------------------------------------------------------------
# Validation helpers (all run BEFORE any subprocess).
# --------------------------------------------------------------------------

_FORBIDDEN_REF_CHARS = set('~^:?*[\\')


def _branch_name_error(name):
    """Return a rejection reason for *name*, or None if it is a safe ref."""
    if not isinstance(name, str) or not name:
        return "branch name must be a non-empty string"
    if name != name.strip():
        return "branch name must not have surrounding whitespace"
    if any(ch.isspace() for ch in name):
        return "branch name must not contain whitespace"
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        return "branch name must not contain control characters"
    if name.startswith("-"):
        return "branch name must not start with '-'"
    if ".." in name:
        return "branch name must not contain '..'"
    bad = sorted({ch for ch in name if ch in _FORBIDDEN_REF_CHARS})
    if bad:
        return "branch name contains forbidden character(s): " + "".join(bad)
    if name.startswith("/") or name.endswith("/"):
        return "branch name must not start or end with '/'"
    if "//" in name:
        return "branch name must not contain '//'"
    if name.endswith("."):
        return "branch name must not end with '.'"
    if "@{" in name or name == "@":
        return "branch name must not contain '@{' or be '@'"
    for part in name.split("/"):
        if not part:
            return "branch name has an empty path component"
        if part.startswith("."):
            return "branch name component must not start with '.'"
        if part.endswith(".lock"):
            return "branch name component must not end with '.lock'"
    return None


def validate_branch_name(name):
    """True if *name* is a branch ref safe to pass as a single argv element."""
    return _branch_name_error(name) is None


def _plain_ref_error(value, label="ref"):
    """Minimal validation for refs that may legitimately contain git
    revision syntax (bases like ``HEAD~1``): non-empty, no whitespace,
    no leading dash (option injection), no NUL."""
    if not isinstance(value, str) or not value:
        return f"{label} must be a non-empty string"
    if value != value.strip():
        return f"{label} must not have surrounding whitespace"
    if any(ch.isspace() for ch in value):
        return f"{label} must not contain whitespace"
    if "\x00" in value:
        return f"{label} must not contain NUL"
    if value.startswith("-"):
        return f"{label} must not start with '-'"
    return None


def _issue_arg(value):
    """Normalize an issue number/URL to (argv_string, number_or_None, error)."""
    if isinstance(value, bool):
        return None, None, "issue reference must be a number or GitHub issue URL"
    if isinstance(value, int):
        if value <= 0:
            return None, None, "issue number must be positive"
        return str(value), value, None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None, None, "issue reference must not be empty"
        if s.isdigit():
            n = int(s)
            if n <= 0:
                return None, None, "issue number must be positive"
            return str(n), n, None
        m = re.search(r"/issues/(\d+)", s)
        if m:
            return str(int(m.group(1))), int(m.group(1)), None
        if s.startswith("http://") or s.startswith("https://"):
            return s, None, None
        return None, None, "issue reference must be a number or GitHub issue URL"
    return None, None, "issue reference must be a number or GitHub issue URL"


def _pr_number(value):
    """Normalize a PR number/URL to (int_or_None, error_or_None)."""
    if isinstance(value, bool):
        return None, "PR number must be a positive integer"
    if isinstance(value, int):
        if value <= 0:
            return None, "PR number must be a positive integer"
        return value, None
    if isinstance(value, str):
        s = value.strip()
        if s.isdigit():
            n = int(s)
            if n <= 0:
                return None, "PR number must be a positive integer"
            return n, None
        m = re.search(r"/pull/(\d+)", s)
        if m:
            return int(m.group(1)), None
    return None, "PR number must be a positive integer or pull request URL"


def _label_names(labels):
    names = []
    for lab in labels or []:
        if isinstance(lab, dict):
            name = lab.get("name")
        else:
            name = lab
        if name is not None and str(name).strip():
            names.append(sanitize(str(name).strip()))
    return names


def _acceptance_items(body):
    """Bullet lines from *body* as plain checklist item texts.

    Existing ``- [ ]`` / ``- [x]`` markers are stripped; the markdown
    renderer re-adds ``- [ ]``. Given/When/Then lines (the kernel
    ``spec_from_issue`` convention) are only used when there are no
    bullets at all.
    """
    bullets = []
    gwt = []
    for line in str(body or "").splitlines():
        s = line.strip()
        m = re.match(r"^[-*+]\s+(?:\[[ xX]\]\s+)?(.*\S)\s*$", s)
        if m:
            bullets.append(m.group(1).strip())
            continue
        if re.match(r"^(Given|When|Then)\b", s):
            gwt.append(s)
    seen = set()
    items = []
    for item in bullets or gwt:
        if item not in seen:
            seen.add(item)
            items.append(item)
    return items


def _spec_markdown(title, body, acceptance, source_url):
    parts = [f"# Spec: {title}", "", "## Issue", ""]
    parts.append(str(body or "").strip() or "(no body)")
    if source_url:
        parts += ["", f"Source: {source_url}"]
    parts += ["", "## Acceptance criteria", ""]
    if acceptance:
        parts += [f"- [ ] {item}" for item in acceptance]
    else:
        parts.append("- (none extracted \u2014 refine manually)")
    return "\n".join(parts) + "\n"


# --------------------------------------------------------------------------
# Runner plumbing
# --------------------------------------------------------------------------

class _CallError(Exception):
    """Internal: a runner invocation failed to produce (rc, out, err)."""

    def __init__(self, code, message):
        super().__init__(message)
        self.code = str(code)
        self.message = sanitize(str(message))


def _default_runner(argv, cwd, timeout):
    """Run *argv* (a list) with captured output. Never a shell."""
    result = subprocess.run(
        list(argv), cwd=str(cwd), timeout=timeout,
        capture_output=True, text=True,
    )
    return (result.returncode, result.stdout or "", result.stderr or "")


class GitHubFlow:
    """GitHub-native workflow: probe, issue -> spec, branch/worktree,
    commit, open PR (create only), CI status, list issues.

    ``runner(argv, cwd, timeout) -> (rc, stdout, stderr)`` is
    injectable for hermetic tests; the default uses subprocess with a
    60s timeout on every call.
    """

    def __init__(self, runner=None, timeout=60):
        self._runner = runner if runner is not None else _default_runner
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            timeout = 60
        self.timeout = int(timeout)
        self._pr_create_supports_json = None
        self._pr_checks_supports_json = None

    # -- low-level ------------------------------------------------------

    def _run(self, argv, cwd=".", timeout=None):
        """Invoke the runner; return sanitized (rc, stdout, stderr).

        Raises _CallError (never propagates runner exceptions) when the
        executable is missing, the call times out, or the runner
        returns something unusable.
        """
        argv = [str(a) for a in argv]
        t = self.timeout if timeout is None else timeout
        if isinstance(t, bool) or not isinstance(t, int) or t <= 0:
            t = self.timeout
        prog = argv[0] if argv else "command"
        try:
            result = self._runner(list(argv), str(cwd), t)
        except FileNotFoundError as e:
            code = "GH_NOT_FOUND" if prog == "gh" else (
                "GIT_NOT_FOUND" if prog == "git" else "CMD_NOT_FOUND")
            raise _CallError(
                code, f"{prog} CLI not found on PATH ({type(e).__name__}: {e})") from e
        except subprocess.TimeoutExpired as e:
            raise _CallError(
                "TIMEOUT",
                f"{' '.join(argv[:2])} timed out after {t}s") from e
        except OSError as e:
            raise _CallError(
                "OS_ERROR", f"{prog} failed to start ({type(e).__name__}: {e})") from e
        except Exception as e:  # noqa: BLE001 - report runner failures, never raise
            raise _CallError(
                "RUNNER_ERROR",
                f"{prog} runner failed ({type(e).__name__}: {e})") from e
        # Normalize tuple-style and CompletedProcess-style results.
        if isinstance(result, (tuple, list)):
            if len(result) != 3:
                raise _CallError(
                    "BAD_RUNNER",
                    f"runner for {prog} must return (rc, stdout, stderr)")
            rc, out, err = result
        elif hasattr(result, "returncode"):
            rc = result.returncode
            out = getattr(result, "stdout", "")
            err = getattr(result, "stderr", "")
        else:
            raise _CallError(
                "BAD_RUNNER",
                f"runner for {prog} must return (rc, stdout, stderr)")
        try:
            rc = int(rc)
        except (TypeError, ValueError) as e:
            raise _CallError(
                "BAD_RUNNER", f"runner for {prog} returned non-integer rc") from e
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", errors="replace")
        # Return RAW output: callers parse JSON from stdout (sanitizing
        # first corrupts legitimate content/structure). Every public
        # return path sanitizes the fields it surfaces.
        return rc, out or "", err or ""

    # -- probe ----------------------------------------------------------

    def probe(self, cwd="."):
        """Measure gh presence/auth, the repo for *cwd*, and the current
        branch. Never raises; every field is measured or honestly null."""
        errors = []  # (code, message) in priority order
        gh_present = False
        authed = False
        repo = None
        branch = None
        try:
            try:
                rc, out, err = self._run(["gh", "auth", "status"], cwd)
                gh_present = True
                if rc == 0:
                    authed = True
                else:
                    detail = _first_line(err or out) or f"gh auth status exited {rc}"
                    errors.append(("NOT_AUTHED", f"gh not authenticated: {detail}"))
            except _CallError as e:
                if e.code == "GH_NOT_FOUND":
                    gh_present = False
                errors.append((e.code, e.message))

            try:
                rc, out, err = self._run(["git", "branch", "--show-current"], cwd)
                if rc == 0:
                    branch = out.strip() or None
                else:
                    detail = _first_line(err or out) or f"git branch exited {rc}"
                    errors.append(("GIT_BRANCH_FAILED", f"git branch: {detail}"))
            except _CallError as e:
                errors.append((e.code, e.message))

            if gh_present:
                try:
                    rc, out, err = self._run(
                        ["gh", "repo", "view", "--json", "nameWithOwner"], cwd)
                    if rc == 0:
                        try:
                            data = json.loads(out)
                        except ValueError:
                            data = None
                        name = data.get("nameWithOwner") if isinstance(data, dict) else None
                        if isinstance(name, str) and name.strip():
                            repo = sanitize(name.strip())
                        else:
                            errors.append((
                                "BAD_JSON",
                                "gh repo view returned no nameWithOwner"))
                    else:
                        detail = _first_line(err or out) or f"gh repo view exited {rc}"
                        combined = f"{err} {out}".lower()
                        if "not a git repository" in combined or "not a git" in combined:
                            errors.append((
                                "NOT_A_GIT_REPO",
                                f"not a git repository (gh repo view failed: {detail})"))
                        else:
                            errors.append(("REPO_VIEW_FAILED",
                                           f"gh repo view failed: {detail}"))
                except _CallError as e:
                    errors.append((e.code, e.message))

            # Capability discovery (older gh has no --json on these commands).
            self._pr_create_supports_json = None
            self._pr_checks_supports_json = None
            if gh_present:
                for attr, argv in (
                    ("_pr_create_supports_json", ["gh", "pr", "create", "--help"]),
                    ("_pr_checks_supports_json", ["gh", "pr", "checks", "--help"]),
                ):
                    try:
                        _rc, out, err = self._run(argv, cwd)
                        setattr(self, attr, "--json" in (out + "\n" + err))
                    except _CallError:
                        setattr(self, attr, None)
        except Exception as e:  # noqa: BLE001 - probe reports, never raises
            errors.append(("PROBE_FAILED", f"probe failed ({type(e).__name__}: {e})"))

        error_code, error = errors[0] if errors else (None, None)
        ready = bool(gh_present and authed and repo is not None and error is None)
        if not ready and error is None:
            error_code, error = "NOT_READY", "gh, authentication, or repo not confirmed"
        if ready:
            summary = (
                f"gh authenticated; repo {repo}; "
                f"branch {branch or '(detached)'}; "
                f"gh pr create --json "
                f"{'supported' if self._pr_create_supports_json else 'unsupported (URL fallback)'}")
        else:
            summary = f"GitHub probe not ready: gh_present={gh_present} authed={authed} repo={repo or 'none'}"
        owner = name = None
        if repo and "/" in repo:
            owner, _, name = repo.partition("/")
            owner, name = owner or None, name or None
        return {
            "ok": ready,
            "status": "ok" if ready else "error",
            "summary": sanitize(summary),
            "gh_present": bool(gh_present),
            "authed": bool(authed),
            "repo": repo,
            "repo_owner": owner,
            "repo_name": name,
            "current_branch": branch,
            "pr_create_supports_json": self._pr_create_supports_json,
            "pr_checks_supports_json": self._pr_checks_supports_json,
            "error": sanitize(error) if error else None,
            "error_code": error_code,
            "code": error_code,
            "next_actions": [],
            "artifacts": [],
        }

    # -- issue -> spec ----------------------------------------------------

    def issue_to_spec(self, issue_url_or_number, cwd="."):
        """Fetch an issue via gh and render a markdown spec.

        Returns fields ``title``, ``body``, ``acceptance`` (plain item
        texts; the markdown renders them as ``- [ ]`` checklist lines),
        ``labels``, ``source_url`` and ``markdown`` shaped
        ``# Spec: <title>`` / ``## Issue`` / ``## Acceptance criteria``.
        """
        empty = {"title": None, "body": "", "acceptance": [],
                 "labels": [], "source_url": None, "markdown": ""}
        arg, _number, reason = _issue_arg(issue_url_or_number)
        if reason:
            return _fail("BAD_ISSUE_REF", reason, **empty)
        try:
            rc, out, err = self._run(
                ["gh", "issue", "view", arg, "--json", "title,body,labels,url"], cwd)
        except _CallError as e:
            return _fail(e.code, e.message, **empty)
        if rc != 0:
            detail = _first_line(err or out) or f"gh issue view exited {rc}"
            return _fail("GH_ISSUE_VIEW_FAILED",
                         f"gh issue view failed: {detail}", **empty)
        try:
            data = json.loads(out)
        except ValueError:
            return _fail("BAD_JSON",
                         "gh issue view returned unparseable JSON", **empty)
        if not isinstance(data, dict):
            return _fail("BAD_JSON",
                         "gh issue view returned non-object JSON", **empty)
        title = sanitize(str(data.get("title") or "").strip()) or f"issue {arg}"
        body = sanitize(str(data.get("body") or ""))
        url = sanitize(str(data.get("url") or "").strip()) or None
        labels = _label_names(data.get("labels"))
        acceptance = _acceptance_items(body)
        markdown = _spec_markdown(title, body, acceptance, url)
        return _ok(
            f"Spec built from issue {_first_line(url or arg)}",
            next_actions=["Implement the acceptance criteria, then open a PR "
                          "with open_pr when ready."],
            title=title, body=body, acceptance=acceptance,
            labels=labels, source_url=url, markdown=markdown,
        )

    # -- branch / worktree --------------------------------------------------

    def create_branch(self, name, base="HEAD", cwd="."):
        """``git checkout -b <name> <base>`` after strict ref validation."""
        reason = _branch_name_error(name)
        if reason:
            return _fail("INVALID_BRANCH", reason,
                         branch=name if isinstance(name, str) else None,
                         base=base if isinstance(base, str) else None)
        reason = _plain_ref_error(base, "base")
        if reason:
            return _fail("INVALID_BASE", reason, branch=name,
                         base=base if isinstance(base, str) else None)
        try:
            rc, out, err = self._run(["git", "checkout", "-b", name, base], cwd)
        except _CallError as e:
            return _fail(e.code, e.message, branch=name, base=base)
        if rc != 0:
            detail = _first_line(err or out) or f"git checkout exited {rc}"
            return _fail("GIT_CHECKOUT_FAILED",
                         f"git checkout -b failed: {detail}",
                         branch=name, base=base)
        return _ok(f"Branch {name} created from {base} and checked out",
                   branch=name, base=base)

    def worktree_add(self, path, branch, cwd="."):
        """``git worktree add <path> <branch>`` (path confinement is the
        caller's job; here we only refuse option-shaped values)."""
        try:
            path_str = str(path)
        except Exception:  # noqa: BLE001
            path_str = ""
        if not path_str or not path_str.strip():
            return _fail("INVALID_PATH", "worktree path must be a non-empty string",
                         path=path_str or None, branch=branch)
        if "\x00" in path_str:
            return _fail("INVALID_PATH", "worktree path must not contain NUL",
                         path=path_str, branch=branch)
        if path_str.startswith("-"):
            return _fail("INVALID_PATH", "worktree path must not start with '-'",
                         path=path_str, branch=branch)
        reason = _branch_name_error(branch)
        if reason:
            return _fail("INVALID_BRANCH", reason, path=path_str,
                         branch=branch if isinstance(branch, str) else None)
        try:
            rc, out, err = self._run(["git", "worktree", "add", path_str, branch], cwd)
        except _CallError as e:
            return _fail(e.code, e.message, path=path_str, branch=branch)
        if rc != 0:
            detail = _first_line(err or out) or f"git worktree exited {rc}"
            return _fail("GIT_WORKTREE_FAILED",
                         f"git worktree add failed: {detail}",
                         path=path_str, branch=branch)
        return _ok(f"Worktree added at {path_str} on branch {branch}",
                   path=path_str, branch=branch)

    # -- commit -------------------------------------------------------------

    def commit_all(self, message, cwd="."):
        """``git add -A`` + ``git commit -m <message>``.

        Refuses honestly (``NOTHING_TO_COMMIT``) when
        ``git status --porcelain`` is empty; the commit is never
        attempted on a clean tree.
        """
        if not isinstance(message, str) or not message.strip():
            return _fail("EMPTY_MESSAGE", "commit message must be a non-empty string",
                         nothing_to_commit=False, changed_files=[], committed=False)
        try:
            rc, out, err = self._run(["git", "status", "--porcelain"], cwd)
        except _CallError as e:
            return _fail(e.code, e.message,
                         nothing_to_commit=False, changed_files=[], committed=False)
        if rc != 0:
            detail = _first_line(err or out) or f"git status exited {rc}"
            return _fail("GIT_STATUS_FAILED", f"git status failed: {detail}",
                         nothing_to_commit=False, changed_files=[], committed=False)
        lines = [ln for ln in out.splitlines() if ln.strip()]
        changed = [(ln[3:].strip() if len(ln) > 3 else ln.strip()) for ln in lines]
        if not lines:
            return _fail(
                "NOTHING_TO_COMMIT",
                "nothing to commit: working tree clean "
                "(git status --porcelain is empty)",
                nothing_to_commit=True, changed_files=[], committed=False)
        try:
            rc, out, err = self._run(["git", "add", "-A"], cwd)
        except _CallError as e:
            return _fail(e.code, e.message,
                         nothing_to_commit=False, changed_files=changed,
                         committed=False)
        if rc != 0:
            detail = _first_line(err or out) or f"git add exited {rc}"
            return _fail("GIT_ADD_FAILED", f"git add -A failed: {detail}",
                         nothing_to_commit=False, changed_files=changed,
                         committed=False)
        try:
            rc, out, err = self._run(["git", "commit", "-m", message], cwd)
        except _CallError as e:
            return _fail(e.code, e.message,
                         nothing_to_commit=False, changed_files=changed,
                         committed=False)
        if rc != 0:
            detail = _first_line(err or out) or f"git commit exited {rc}"
            return _fail("GIT_COMMIT_FAILED", f"git commit failed: {detail}",
                         nothing_to_commit=False, changed_files=changed,
                         committed=False)
        return _ok(f"Committed {len(changed)} changed file(s)",
                   message=sanitize(message), changed_files=changed,
                   nothing_to_commit=False, committed=True)

    # -- PR (create only; never merge, never force-push) --------------------

    def open_pr(self, title, body="", base="main", draft=False, cwd="."):
        """Push the current branch and open a pull request against *base*.

        Push is always plain ``git push -u origin <branch>`` -- never a
        force push. ``--json`` is passed only when ``probe`` measured
        support; otherwise the PR URL (and number) is parsed from
        plain stdout, which succeeds on every gh version.
        """
        fields = {"branch": None, "base": base if isinstance(base, str) else None,
                    "number": None, "url": None, "pushed": False,
                    "draft": bool(draft)}
        if not isinstance(title, str) or not title.strip():
            return _fail("EMPTY_TITLE", "PR title must be a non-empty string", **fields)
        if body is None:
            body = ""
        if not isinstance(body, str):
            return _fail("BAD_BODY", "PR body must be a string", **fields)
        reason = _plain_ref_error(base, "base")
        if reason:
            return _fail("INVALID_BASE", reason, **fields)

        try:
            rc, out, err = self._run(["git", "branch", "--show-current"], cwd)
        except _CallError as e:
            return _fail(e.code, e.message, **fields)
        branch = out.strip() if rc == 0 else ""
        if rc != 0 or not branch:
            detail = _first_line(err or out) or "detached HEAD or not a git repository"
            return _fail("NO_BRANCH",
                         f"cannot open PR without a current branch: {detail}",
                         **fields)
        if not validate_branch_name(branch):
            return _fail("INVALID_BRANCH",
                         f"current branch name failed validation: {branch!r}",
                         **fields)
        fields["branch"] = branch

        try:
            rc, out, err = self._run(["git", "push", "-u", "origin", branch], cwd)
        except _CallError as e:
            return _fail(e.code, e.message, **fields)
        if rc != 0:
            detail = _first_line(err or out) or f"git push exited {rc}"
            return _fail("PUSH_FAILED", f"git push failed: {detail}", **fields)
        fields["pushed"] = True

        argv = ["gh", "pr", "create", "--title", title,
                "--body", body, "--base", base]
        if draft:
            argv.append("--draft")
        use_json = self._pr_create_supports_json is True
        if use_json:
            argv += ["--json", "number,url"]
        try:
            rc, out, err = self._run(argv, cwd)
        except _CallError as e:
            return _fail(e.code, e.message, **fields)
        if rc != 0:
            detail = _first_line(err or out) or f"gh pr create exited {rc}"
            return _fail("PR_CREATE_FAILED",
                         f"gh pr create failed: {detail}", **fields)

        number = None
        url = None
        if use_json:
            try:
                data = json.loads(out)
            except ValueError:
                data = None
            if isinstance(data, dict):
                if isinstance(data.get("number"), int):
                    number = data["number"]
                if isinstance(data.get("url"), str) and data["url"].strip():
                    url = sanitize(data["url"].strip())
        if not url:
            m = re.search(r"https://[^\s\"']+/pull/\d+", out)
            if m:
                url = sanitize(m.group(0).rstrip(".,)\"'"))
        if url and number is None:
            m = re.search(r"/pull/(\d+)", url)
            if m:
                number = int(m.group(1))
        if not url and number is None:
            return _fail(
                "BAD_OUTPUT",
                "gh pr create succeeded but no PR URL or number could be "
                "parsed from its output",
                stdout=sanitize(out)[:500], **fields)
        summary = (f"Pull request #{number} opened against {base}" if number
                   else f"Pull request opened against {base}")
        fields["number"] = number
        fields["url"] = url
        return _ok(
            summary,
            next_actions=["Review the pull request on GitHub. Merging is "
                          "a human step; this module never merges pull requests."],
            title=sanitize(title), **fields,
        )

    # -- CI status ------------------------------------------------------------

    def ci_status(self, pr_number, cwd="."):
        """CI checks for a PR via ``gh pr checks``.

        Prefers ``--json`` when supported/unknown and falls back to
        parsing the text table (older gh). Returns ``checks`` plus
        ``overall`` in ``pass|fail|pending|none``. A failing CI run is
        data, not a tool error: ``ok`` is False only when no check
        data could be fetched or parsed.
        """
        n, reason = _pr_number(pr_number)
        if reason:
            return _fail("BAD_PR_NUMBER", reason,
                         pr_number=None, checks=[], overall="none")
        checks = None
        source = None
        if self._pr_checks_supports_json is not False:
            try:
                rc, out, err = self._run(
                    ["gh", "pr", "checks", str(n), "--json",
                     "name,state,conclusion,startedAt,completedAt"], cwd)
                parsed = _parse_checks_json(out)
                if parsed is not None:
                    checks, source = parsed, "json"
            except _CallError as e:
                if e.code in ("GH_NOT_FOUND", "TIMEOUT"):
                    return _fail(e.code, e.message, pr_number=n,
                                 checks=[], overall="none")
                # otherwise fall through to the text form
        if checks is None:
            try:
                rc, out, err = self._run(["gh", "pr", "checks", str(n)], cwd)
            except _CallError as e:
                return _fail(e.code, e.message, pr_number=n,
                             checks=[], overall="none")
            parsed = _parse_checks_text(out)
            if parsed or rc == 0:
                # rc!=0 with parseable rows (gh exits non-zero when
                # checks fail/pend) still counts as fetched data.
                checks, source = parsed, "text"
            else:
                detail = _first_line(err or out) or f"gh pr checks exited {rc}"
                return _fail("GH_PR_CHECKS_FAILED",
                             f"gh pr checks failed: {detail}",
                             pr_number=n, checks=[], overall="none")
        overall = _overall(checks)
        return _ok(f"CI for PR #{n}: {overall} ({len(checks)} check(s))",
                   pr_number=n, checks=checks, overall=overall, source=source)

    # -- issue list -----------------------------------------------------------

    def list_issues(self, state="open", limit=20, cwd="."):
        """``gh issue list`` as ``[{number,title,state,url,labels}]``."""
        if state not in ("open", "closed", "all"):
            return _fail("BAD_STATE",
                         "state must be one of: open, closed, all",
                         issues=[], count=0, state=state)
        if isinstance(limit, bool):
            return _fail("BAD_LIMIT", "limit must be an integer",
                         issues=[], count=0, state=state)
        if isinstance(limit, int):
            limit_int = limit
        elif isinstance(limit, str) and limit.strip().isdigit():
            limit_int = int(limit.strip())
        else:
            return _fail("BAD_LIMIT", "limit must be an integer",
                         issues=[], count=0, state=state)
        limit_int = max(1, min(100, limit_int))
        try:
            rc, out, err = self._run(
                ["gh", "issue", "list", "--state", state,
                 "--limit", str(limit_int),
                 "--json", "number,title,state,url,labels"], cwd)
        except _CallError as e:
            return _fail(e.code, e.message, issues=[], count=0, state=state)
        if rc != 0:
            detail = _first_line(err or out) or f"gh issue list exited {rc}"
            return _fail("GH_ISSUE_LIST_FAILED",
                         f"gh issue list failed: {detail}",
                         issues=[], count=0, state=state)
        try:
            data = json.loads(out)
        except ValueError:
            return _fail("BAD_JSON", "gh issue list returned unparseable JSON",
                         issues=[], count=0, state=state)
        if not isinstance(data, list):
            return _fail("BAD_JSON", "gh issue list returned non-array JSON",
                         issues=[], count=0, state=state)
        issues = []
        for item in data:
            if isinstance(item, dict):
                issues.append({
                    "number": item.get("number"),
                    "title": sanitize(str(item.get("title") or "")),
                    "state": sanitize(str(item.get("state") or "")) or None,
                    "url": sanitize(str(item.get("url") or "")) or None,
                    "labels": _label_names(item.get("labels")),
                })
            else:
                issues.append({"number": None,
                               "title": sanitize(str(item)),
                               "state": None, "url": None, "labels": []})
        return _ok(f"{len(issues)} {state} issue(s) (limit {limit_int})",
                   issues=issues, count=len(issues),
                   state=state, limit=limit_int)


# --------------------------------------------------------------------------
# CI check parsing
# --------------------------------------------------------------------------

_PASS_CONCLUSIONS = {"SUCCESS"}
_FAIL_CONCLUSIONS = {"FAILURE", "TIMED_OUT", "CANCELLED", "STARTUP_FAILURE",
                     "ACTION_REQUIRED"}
_SKIP_CONCLUSIONS = {"SKIPPED", "NEUTRAL"}
_PENDING_STATES = {"PENDING", "IN_PROGRESS", "QUEUED", "WAITING", "REQUESTED",
                   "EXPECTED"}


def _bucket_from_json(state, conclusion):
    s = str(state or "").upper()
    c = str(conclusion or "").upper()
    if c in _PASS_CONCLUSIONS or s == "SUCCESS":
        return "pass"
    if c in _FAIL_CONCLUSIONS or s in ("FAILURE", "ERROR"):
        return "fail"
    if c in _SKIP_CONCLUSIONS or s == "SKIPPED":
        return "skipped"
    if s == "COMPLETED":
        return "unknown"  # finished but no conclusion recorded — not pending forever
    if s in _PENDING_STATES:
        return "pending"
    if not s and not c:
        return "unknown"
    return "unknown"


def _parse_checks_json(out):
    try:
        data = json.loads(out)
    except (ValueError, TypeError):
        return None
    items = None
    if isinstance(data, list):
        items = data
    elif isinstance(data, dict) and isinstance(data.get("checks"), list):
        items = data["checks"]
    elif isinstance(data, dict) and "name" in data:
        items = [data]
    if items is None:
        return None
    checks = []
    for item in items:
        if not isinstance(item, dict):
            continue
        state = item.get("state")
        conclusion = item.get("conclusion")
        checks.append({
            "name": sanitize(str(item.get("name") or "")),
            "state": sanitize(str(state)) if state is not None else None,
            "conclusion": (sanitize(str(conclusion))
                           if conclusion is not None else None),
            "startedAt": (sanitize(str(item["startedAt"]))
                          if item.get("startedAt") is not None else None),
            "completedAt": (sanitize(str(item["completedAt"]))
                            if item.get("completedAt") is not None else None),
            "bucket": _bucket_from_json(state, conclusion),
        })
    return checks


_TEXT_BUCKETS = {
    "\u2713": "pass", "\u2714": "pass",
    "X": "fail", "\u2717": "fail", "\u2715": "fail", "\u2718": "fail",
    "-": "pending", "*": "pending",
    "\u25cb": "skipped",
}
_TEXT_WORD_BUCKETS = {
    "pass": "pass", "passed": "pass", "success": "pass", "ok": "pass",
    "fail": "fail", "failed": "fail", "failure": "fail", "error": "fail",
    "pending": "pending", "queued": "pending", "running": "pending",
    "in_progress": "pending",
    "skipped": "skipped", "skipping": "skipped",
}
_BUCKET_STATE = {"pass": "SUCCESS", "fail": "FAILURE",
                 "pending": "PENDING", "skipped": "SKIPPED"}
_ELAPSED_RE = re.compile(
    r"^(\d+[smhd])+$|^(\d+:\d{2})$|^\d+(\.\d+)?s$")


def _parse_checks_text(out):
    checks = []
    for line in str(out or "").splitlines():
        s = line.strip()
        if not s or s.lower().startswith("no checks"):
            continue
        tokens = s.split()
        first = tokens[0] if tokens else ""
        if first in _TEXT_BUCKETS:
            bucket, rest = _TEXT_BUCKETS[first], tokens[1:]
        elif first.lower() in _TEXT_WORD_BUCKETS:
            bucket, rest = _TEXT_WORD_BUCKETS[first.lower()], tokens[1:]
        else:
            continue  # header/summary chatter, not a check row
        if not rest:
            continue
        name = rest[0]
        elapsed = None
        link = None
        for tok in rest[1:]:
            if tok.startswith("http://") or tok.startswith("https://"):
                link = tok
            elif elapsed is None and _ELAPSED_RE.match(tok):
                elapsed = tok
        state = _BUCKET_STATE.get(bucket)
        checks.append({
            "name": sanitize(name),
            "state": state,
            "conclusion": state if bucket in ("pass", "fail", "skipped") else None,
            "startedAt": None,
            "completedAt": None,
            "bucket": bucket,
            "elapsed": elapsed,
            "link": sanitize(link) if link else None,
        })
    return checks


def _overall(checks):
    if not checks:
        return "none"
    buckets = {c.get("bucket") for c in checks}
    if "fail" in buckets:
        return "fail"
    if "pending" in buckets or "unknown" in buckets:
        return "pending"
    return "pass"
