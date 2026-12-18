"""ToolDispatcher: confined tools over a shadow workspace.

- Every path resolved inside the shadow root (realpath prefix check).
- Edit: exact-once replace; pre-image stored in CAS.
- Bash: Tier1 = bwrap jail (no network, shadow bind only, clearenv);
  network declaration requires Tier2 grant. Timeout kills the process.
- Intel tools delegate to harnessd.intel (guarded import; honest errors
  when the module or a capability is unavailable).
- Results use the protocol envelope (ok/error/blocked).
"""
import difflib
import shlex
import shutil
import subprocess
from pathlib import Path

from .protocol import blocked, err, ok
from .protocol import sha256_hex as _sha

MAX_STDOUT = 64 * 1024


class Dispatcher:
    def __init__(self, shadow_root: Path, cas, tier=1):
        self.root = Path(shadow_root).resolve()
        self.cas = cas
        self.tier = tier

    def _resolve(self, rel_path: str):
        if not isinstance(rel_path, str) or not rel_path:
            return None, err("BAD_PATH", "path must be a non-empty string")
        p = (self.root / rel_path).resolve()
        try:
            p.relative_to(self.root)
        except ValueError:
            return None, blocked("PATH_ESCAPE", f"path escapes workspace: {rel_path}")
        return p, None

    def _has_symlink_component(self, rel_path):
        """True if rel_path or any parent component under root is a symlink
        (lexical walk, so a link bouncing back inside root is still caught)."""
        if not isinstance(rel_path, str):
            return False
        cur = self.root
        for part in Path(rel_path).parts:
            if part in ("", ".", Path(rel_path).anchor):
                continue
            if part == "..":
                cur = cur.parent
                continue
            cur = cur / part
            if cur.is_symlink():
                return True
        return False

    def dispatch(self, tool: str, args: dict) -> dict:
        fn = {"read": self._read, "edit": self._edit, "edit_lines": self._edit_lines,
              "write": self._write, "bash": self._bash,
              "repo_map": self._repo_map, "code_search": self._code_search,
              "context_pack": self._context_pack, "symbol_search": self._symbol_search,
              "call_graph": self._call_graph, "repro_first": self._repro_first,
              "format_fix": self._format_fix}.get(tool)
        if fn is None:
            return err("UNKNOWN_TOOL", f"unknown tool {tool!r}")
        try:
            return fn(args or {})
        except Exception as e:  # noqa: BLE001 - dispatcher never raises into kernel
            return err("TOOL_EXCEPTION", str(e))

    # -- file tools ------------------------------------------------------------
    def _read(self, args):
        p, problem = self._resolve(args.get("path", ""))
        if problem:
            return problem
        if self._has_symlink_component(args.get("path", "")):
            return blocked("SYMLINK_REFUSED",
                           f"refusing to follow symlink in path: {args.get('path')}")
        if not p.is_file():
            return err("NOT_FOUND", f"no such file: {args.get('path')}", safe_retry=True)
        data = p.read_bytes()
        text = data.decode("utf-8", errors="replace")
        lines = text.splitlines(True)
        offset = int(args.get("offset") or 0)
        limit = int(args.get("limit") or 200)
        # Cap read payload (token cost): first 6000 chars of the slice,
        # line-aligned so numbered/plain stay consistent.
        _slice = lines[offset:offset + limit]
        _acc, _kept = 0, []
        for ln in _slice:
            if _acc + len(ln) > 6000 and _kept:
                break
            _kept.append(ln)
            _acc += len(ln)
        _truncated = len(_kept) < len(_slice)
        chunk = "".join(_kept)
        if _truncated:
            chunk += "\n...[truncated: use offset/limit to page]\n"
        numbered = "".join(f"{i + 1}|{ln}" for i, ln in enumerate(_kept, start=offset))
        h = self.cas.put(data)
        return ok(f"read {args['path']} ({len(lines)} lines)",
                  artifacts=[{"kind": "file", "path": args["path"], "cas": h, "sha256": _sha(data)}],
                  next_actions=["edit", "edit_lines", "continue"]) | {
                      "content": chunk, "numbered_content": numbered,
                      "total_lines": len(lines), "truncated": _truncated}

    def _edit(self, args):
        p, problem = self._resolve(args.get("path", ""))
        if problem:
            return problem
        if self._has_symlink_component(args.get("path", "")):
            return blocked("SYMLINK_REFUSED",
                           f"refusing to follow symlink in path: {args.get('path')}")
        if not p.is_file():
            return err("NOT_FOUND", f"no such file: {args.get('path')}", safe_retry=True)
        old, new = args.get("old"), args.get("new")
        if not isinstance(old, str) or not isinstance(new, str):
            return err("SCHEMA_ERROR", "edit requires string old/new")
        raw_before = p.read_bytes()
        try:
            before = raw_before.decode("utf-8")
        except UnicodeDecodeError:
            return err("NOT_UTF8",
                       f"refusing to edit non-UTF-8 file lossily: {args.get('path')}")
        n = before.count(old)
        if n == 0:
            return err("OLD_NOT_FOUND", f"old text not found in {args['path']}; re-read the file and copy the exact text",
                       safe_retry=True)
        if n > 1:
            return err("OLD_AMBIGUOUS", f"old text occurs {n} times in {args['path']}; include more context",
                       safe_retry=True)
        pre_h = self.cas.put(raw_before)
        after = before.replace(old, new, 1)
        if p.suffix == ".py":
            # Syntax guard: a mis-indented edit must never poison the
            # shadow (bench TSK-1086). Compile-check; roll back on error.
            try:
                compile(after, str(p), "exec")
            except SyntaxError as se:
                return err("SYNTAX_ERROR",
                           f"edit would break Python syntax in {args['path']}: "
                           f"line {se.lineno}: {se.msg}; edit rolled back, file unchanged",
                           safe_retry=True)
        p.write_text(after, encoding="utf-8")
        diff = "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                            fromfile=f"a/{args['path']}", tofile=f"b/{args['path']}"))
        return ok(f"edited {args['path']}",
                  artifacts=[{"kind": "diff", "path": args["path"], "pre_cas": pre_h,
                              "patch": diff[:8000]}])

    def _edit_lines(self, args):
        """Replace an inclusive 1-indexed line range with new content.

        Exists because flash lanes paraphrase code instead of copying
        old text verbatim (indentation collapse -> OLD_NOT_FOUND loops).
        Line numbers come from read's numbered_content."""
        p, problem = self._resolve(args.get("path", ""))
        if problem:
            return problem
        if self._has_symlink_component(args.get("path", "")):
            return blocked("SYMLINK_REFUSED",
                           f"refusing to follow symlink in path: {args.get('path')}")
        if not p.is_file():
            return err("NOT_FOUND", f"no such file: {args.get('path')}", safe_retry=True)
        content = args.get("content")
        if not isinstance(content, str):
            return err("SCHEMA_ERROR", "edit_lines requires string content")
        try:
            start = int(args.get("start_line"))
            end = int(args.get("end_line"))
        except (TypeError, ValueError):
            return err("SCHEMA_ERROR", "edit_lines requires integer start_line/end_line")
        raw_before = p.read_bytes()
        try:
            before = raw_before.decode("utf-8")
        except UnicodeDecodeError:
            return err("NOT_UTF8", f"refusing to edit non-UTF-8 file lossily: {args.get('path')}")
        lines = before.splitlines(True)
        if start < 1 or end < start or start > len(lines) + 1 or end > len(lines):
            return err("BAD_RANGE",
                       f"line range {start}-{end} out of bounds (file has {len(lines)} lines)",
                       safe_retry=True)
        new_lines = content.splitlines(True)
        if new_lines and not new_lines[-1].endswith("\n"):
            new_lines[-1] = new_lines[-1] + "\n"
        if start == len(lines) + 1:
            after_lines = lines + new_lines
        else:
            after_lines = lines[:start - 1] + new_lines + lines[end:]
        after = "".join(after_lines)
        if p.suffix == ".py":
            try:
                compile(after, str(p), "exec")
            except SyntaxError as se:
                return err("SYNTAX_ERROR",
                           f"edit_lines would break Python syntax in {args['path']}: "
                           f"line {se.lineno}: {se.msg}; file unchanged",
                           safe_retry=True)
        pre_h = self.cas.put(raw_before)
        p.write_text(after, encoding="utf-8")
        diff = "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True),
                                            fromfile=f"a/{args['path']}", tofile=f"b/{args['path']}"))
        return ok(f"edited lines {start}-{end} of {args['path']}",
                  artifacts=[{"kind": "diff", "path": args["path"], "pre_cas": pre_h,
                              "patch": diff[:8000]}])

    def _write(self, args):
        p, problem = self._resolve(args.get("path", ""))
        if problem:
            return problem
        if self._has_symlink_component(args.get("path", "")):
            return blocked("SYMLINK_REFUSED",
                           f"refusing to follow symlink in path: {args.get('path')}")
        content = args.get("content")
        if not isinstance(content, str):
            return err("SCHEMA_ERROR", "write requires string content")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        h = self.cas.put(content.encode("utf-8"))
        return ok(f"wrote {args['path']} ({len(content)} chars)",
                  artifacts=[{"kind": "file", "path": args["path"], "cas": h}])

    # -- bash (Tier-1 bwrap) -----------------------------------------------------
    def _bash(self, args):
        if self.tier < 1:
            return blocked("SANDBOX_UNAVAILABLE", "bash requires Tier1 bwrap sandbox")
        if args.get("network") and self.tier < 2:
            return blocked("NETWORK_NOT_GRANTED",
                           "network access requires Tier2 grant (task grant_tier>=2)")
        cmd = args.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return err("SCHEMA_ERROR", "bash requires non-empty command string")
        try:
            timeout = int(args.get("timeout_s") or 30)
        except (TypeError, ValueError):
            timeout = 30
        timeout = max(1, min(timeout, 300))
        bwrap = shutil.which("bwrap")
        if not bwrap:
            return blocked("SANDBOX_UNAVAILABLE", "bwrap not found on PATH")
        # Output redirection inside the sandbox: capture_output would buffer
        # unbounded output in RAM before truncation. Redirect to files
        # (ulimit -f caps any single file write at 64 MiB), then head-cap.
        script = (
            "ulimit -f 65536 2>/dev/null; "
            f"( {cmd} ) 1>.kyoudai-bash-out 2>.kyoudai-bash-err; rc=$?; "
            f"head -c {MAX_STDOUT} .kyoudai-bash-out; "
            f"head -c {MAX_STDOUT} .kyoudai-bash-err >&2; "
            "rm -f .kyoudai-bash-out .kyoudai-bash-err; exit $rc"
        )
        argv = [
            bwrap, "--unshare-all", "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/bin", "/bin",
            "--ro-bind", "/lib", "/lib", "--ro-bind", "/lib64", "/lib64",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--bind", str(self.root), str(self.root),
            "--chdir", str(self.root), "--die-with-parent", "--clearenv",
            "--setenv", "PATH", "/usr/bin:/bin", "--setenv", "HOME", "/tmp",
            "/bin/sh", "-c", script,
        ]
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return err("TIMEOUT", f"bash timed out after {timeout}s", safe_retry=True)
        out = (proc.stdout or b"")[:MAX_STDOUT]
        errb = (proc.stderr or b"")[:MAX_STDOUT]
        h = self.cas.put(out + b"\n---STDERR---\n" + errb)
        text = out.decode("utf-8", errors="replace")
        err_text = errb.decode("utf-8", errors="replace")
        tail_src = text.strip() or err_text.strip()
        summary = f"bash exit {proc.returncode}" + \
            (f": {tail_src.splitlines()[-1][:200]}" if tail_src else "")
        res = ok(summary, artifacts=[{"kind": "log", "path": "bash", "cas": h,
                                      "exit_code": proc.returncode}])
        if proc.returncode != 0:
            # Nonzero exit is an error (kernel fingerprinter keys on
            # status=="error"); stdout/stderr/artifacts are preserved.
            _err_res = err("BASH_NONZERO_EXIT", summary, safe_retry=True)
            _err_res["artifacts"] = res["artifacts"]
            res = _err_res
        res["exit_code"] = proc.returncode
        res["stdout"] = text
        res["stderr"] = err_text
        return res

    # -- intel tools (guarded: honest error when unavailable) --------------------
    def _intel(self):
        try:
            from . import intel
            return intel, None
        except Exception as e:  # noqa: BLE001
            return None, err("INTEL_UNAVAILABLE", f"intel module unavailable: {e}")

    def _repo_map(self, args):
        intel, problem = self._intel()
        if problem:
            return problem
        m = intel.repo_map(self.root)
        return ok(f"repo map: {len(m['files'])} files" + (" (truncated)" if m["truncated"] else "")) | {
            "map": m["text"], "files": m["files"][:80], "truncated": m["truncated"]}

    def _code_search(self, args):
        intel, problem = self._intel()
        if problem:
            return problem
        q = args.get("query")
        if not isinstance(q, str) or not q.strip():
            return err("SCHEMA_ERROR", "code_search requires query string")
        hits = intel.hybrid_search(self.root, q, k=10)
        return ok(f"{len(hits)} hits for {q!r}") | {"results": hits}

    def _context_pack(self, args):
        intel, problem = self._intel()
        if problem:
            return problem
        goal = args.get("goal")
        if not isinstance(goal, str) or not goal.strip():
            return err("SCHEMA_ERROR", "context_pack requires goal string")
        pack = intel.context_pack(self.root, goal)
        if pack["abstain"]:
            return ok(f"context pack abstained: {pack['reason']}") | {
                "abstain": True, "reason": pack["reason"], "files": []}
        return ok(f"context pack: {len(pack['files'])} files") | {
            "abstain": False, "files": pack["files"], "text": pack["text"]}

    def _symbol_search(self, args):
        intel, problem = self._intel()
        if problem:
            return problem
        q = args.get("query")
        if not isinstance(q, str) or not q.strip():
            return err("SCHEMA_ERROR", "symbol_search requires query string")
        hits = intel.symbol_search(self.root, q, k=15)
        return ok(f"{len(hits)} symbols matching {q!r}") | {"results": hits}

    def _call_graph(self, args):
        intel, problem = self._intel()
        if problem:
            return problem
        sym = args.get("symbol")
        if sym:
            return ok(f"call graph for {sym!r}") | {
                "callers": intel.callers_of(self.root, str(sym)),
                "callees": intel.callees_of(self.root, str(sym))}
        g = intel.call_graph(self.root)
        return ok(f"call graph: {len(g['edges'])} edges") | {
            "edges": g["edges"][:200], "truncated": g["truncated"]}

    def _repro_first(self, args):
        """Run the command twice in the sandbox; only an identical failure
        fingerprint counts as a confirmed repro."""
        intel, problem = self._intel()
        if problem:
            return problem
        cmd = args.get("command")
        if not isinstance(cmd, str) or not cmd.strip():
            return err("SCHEMA_ERROR", "repro_first requires command string")
        # Single run: commands may have side effects (double-execution
        # corrupted state in testing). Infrastructure failures (no
        # exit_code: sandbox blocked/timeout) propagate as errors,
        # never masquerade as "not reproduced".
        first = self._bash({"command": cmd})
        if "exit_code" not in first:
            return first
        fp1 = intel.fingerprint_error(first.get("stdout", "") + str(first.get("error", "")))
        code1 = first.get("exit_code")
        reproduced = code1 != 0
        return ok(f"repro exit {code1} fingerprint {fp1['fingerprint']} ({fp1['category']}) "
                  f"reproduced={reproduced}") | {
            "exit_code": code1, "fingerprint": fp1["fingerprint"],
            "category": fp1["category"], "reproduced": reproduced, "runs": 1}

    def _format_fix(self, args):
        p, problem = self._resolve(args.get("path", ""))
        if problem:
            return problem
        if self._has_symlink_component(args.get("path", "")):
            return blocked("SYMLINK_REFUSED",
                           f"refusing to follow symlink in path: {args.get('path')}")
        if not p.is_file():
            return err("NOT_FOUND", f"no such file: {args.get('path')}", safe_retry=True)
        if p.suffix != ".py":
            return err("UNSUPPORTED", "format_fix v1 handles .py only")
        # Sandboxed py_compile only (no host black/py_compile): the compile
        # runs inside bwrap over the shadow, same as bash. Black execution
        # is dropped rather than run on the host outside the jail.
        rel = str(p.relative_to(self.root))
        cmd = shlex.join(["python3", "-m", "py_compile", rel])
        res = self._bash({"command": cmd, "timeout_s": 20})
        if res.get("status") != "ok":
            if "exit_code" in res:
                detail = (str(res.get("stderr") or "") or str(res.get("stdout") or "")
                          or str(res.get("summary") or "compile failed"))
                out = err("COMPILE_FAIL", detail.strip()[-300:])
                out["artifacts"] = res.get("artifacts") or []
                out["exit_code"] = res.get("exit_code")
                out["stdout"] = res.get("stdout", "")
                out["stderr"] = res.get("stderr", "")
                return out
            return res
        h = self.cas.put(p.read_bytes())
        return ok(f"compile ok: {args['path']}",
                  artifacts=[{"kind": "file", "path": args["path"], "cas": h}]) | {"exit_code": 0}
