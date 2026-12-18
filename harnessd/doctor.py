"""Doctor v2: measured probes D00-D16 -> capability manifest bound to
approvals. Every probe reports, never raises. Fields are measured or
honestly null — nothing is fabricated. Manifest hash is recorded on
diff-gate applies so an approval ties to the capabilities at that moment.
"""
import hashlib
import json
import re
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

from .prompt import TOOL_SCHEMAS, extract_action


def _probe(pid, name, fn):
    try:
        status, detail = fn()
    except Exception as e:  # noqa: BLE001 - Doctor reports, never raises
        status, detail = "fail", f"{type(e).__name__}: {e}"
    return {"id": pid, "name": name, "status": status, "detail": str(detail)[:300]}


def run_doctor(kernel):
    cfg = kernel.config
    gw = kernel.gateway
    models_cfg = cfg.get("models", {})
    primary = models_cfg.get("primary", "tagflow-code-flash-1")
    fallbacks = models_cfg.get("fallback") or []
    judge_model = (cfg.get("judge", {}) or {}).get("model") or \
        (fallbacks[0] if fallbacks else primary)
    browser_base = (cfg.get("doctor", {}) or {}).get("browser_url", "http://127.0.0.1:7613")

    def d00():
        return "pass", f"config hash {kernel.config_hash[:12]}…"

    def d01():
        ok, checked, broken, _head = kernel.ledger.verify()
        return ("pass" if ok else "fail"), \
            f"chain {checked} entries" + ("" if ok else f" broken at {broken}")

    def d02():
        cas_dir = kernel.base / "cas"
        blobs = [p for p in cas_dir.rglob("*") if p.is_file()] if cas_dir.is_dir() else []
        bad = 0
        for p in blobs[:50]:
            if p.name != hashlib.sha256(p.read_bytes()).hexdigest():
                bad += 1
        return ("pass" if bad == 0 else "fail"), \
            f"{len(blobs)} blobs, {bad} mismatched (spot-checked 50)"

    def d03():
        bwrap = shutil.which("bwrap")
        if not bwrap:
            return "warn", "bwrap absent — bash tool will refuse (SANDBOX_UNAVAILABLE)"
        r = subprocess.run([bwrap, "--ro-bind", "/", "/", "/bin/true"],
                           capture_output=True, timeout=10)
        return ("pass" if r.returncode == 0 else "fail"), f"bwrap at {bwrap}"

    def _routable_models():
        # Primary/fallbacks may live on ANY routed provider (bench
        # 2026-12-09 promoted Groq to primary); routable = in the
        # primary catalog OR in gateway routes OR configured models.
        models = set()
        try:
            models.update(gw.list_models() or [])
        except Exception:  # noqa: BLE001 - routes below still count
            pass
        try:
            models.update((getattr(gw, "routes", {}) or {}).keys())
        except Exception:  # noqa: BLE001
            pass
        try:
            models.update(getattr(gw, "models", []) or [])
        except Exception:  # noqa: BLE001
            pass
        return models

    def d04():
        models = _routable_models()
        return ("pass" if primary in models else "fail"), \
            f"primary {primary} routable: {primary in models}"

    def d05():
        if not fallbacks:
            return "warn", "no fallback configured"
        models = _routable_models()
        missing = [m for m in fallbacks if m not in models]
        return ("pass" if not missing else "fail"), \
            f"fallbacks present: {fallbacks} missing={missing}"

    def d06():
        try:
            with urllib.request.urlopen(browser_base + "/api/agent-cursor?since=0", timeout=2) as r:
                return ("pass" if r.status == 200 else "fail"), f"browser server at {browser_base}"
        except Exception as e:  # noqa: BLE001
            return "warn", f"browser server unreachable: {e}"

    def d07():
        free_gb = shutil.disk_usage(kernel.base).free / (1024 ** 3)
        return ("pass" if free_gb >= 2 else "fail"), f"{free_gb:.1f} GiB free"

    def d08():
        roots = [kernel.base / "skills",
                 Path.home() / ".config" / "opencode" / "skills",
                 Path(__file__).resolve().parent.parent / ".claude" / "skills"]
        found = [str(r) for r in roots if r.is_dir()]
        return ("pass" if found else "warn"), f"skill roots: {found or 'none'}"

    def d09():
        corpus = kernel._corpus_dir()
        n = len(list(corpus.glob("*.json"))) if corpus.is_dir() else 0
        return ("pass" if n >= 30 else "warn"), f"{n} corpus cases at {corpus}"

    def d10():
        return "pass", f"{len(TOOL_SCHEMAS)} tools advertised: {', '.join(sorted(TOOL_SCHEMAS))}"

    def d11():
        a = extract_action("```md\ntool: final\n---\nx\n```")
        return ("pass" if a["tool"] == "final" else "fail"), "markdown protocol roundtrip"

    def d12():
        probe = kernel.base / ".doctor-write-test"
        probe.write_text("x")
        probe.unlink()
        return "pass", "state dir writable"

    def d13():
        from .prompt import ProtocolError
        try:
            extract_action('{"tool": "bogus_open", "args": {}}')
            return "fail", "unknown tool NOT rejected"
        except ProtocolError:
            return "pass", "unknown tool rejected by schema"

    def d14():
        cfg_path = kernel.base.parent / "config.toml"
        text = cfg_path.read_text(errors="replace") if cfg_path.is_file() else ""
        leaked = bool(re.search(r"sk-[A-Za-z0-9]{16,}|api[_-]?key\s*=\s*['\"][^'\"]+", text, re.I))
        return ("fail" if leaked else "pass"), "no inline secrets in config.toml"

    def d15():
        kernel._publish("__doctor_probe__", {"type": "probe", "ts_ms": int(time.time() * 1000)})
        evs = kernel.events_since("__doctor_probe__", 0)
        return ("pass" if evs else "warn"), f"event feed readable ({len(evs)} buffered)"

    def d16():
        models = _routable_models()
        return ("pass" if judge_model in models else "warn"), \
            f"judge model {judge_model} routable={judge_model in models} " \
            f"breaker_failures={gw.breaker_state(judge_model)['failures']}"

    probes = [
        _probe("D00", "config-frozen", d00), _probe("D01", "ledger-chain", d01),
        _probe("D02", "cas-integrity", d02), _probe("D03", "sandbox-bwrap", d03),
        _probe("D04", "provider-primary", d04), _probe("D05", "provider-fallback", d05),
        _probe("D06", "browser-server", d06), _probe("D07", "disk-headroom", d07),
        _probe("D08", "skills-roots", d08), _probe("D09", "corpus-present", d09),
        _probe("D10", "tool-manifest", d10), _probe("D11", "protocol-roundtrip", d11),
        _probe("D12", "state-writable", d12), _probe("D13", "refusal-path", d13),
        _probe("D14", "secrets-scan", d14), _probe("D15", "event-feed", d15),
        _probe("D16", "judge-model", d16),
    ]
    manifest_src = {"probes": probes, "config_hash": kernel.config_hash,
                    "tools": sorted(TOOL_SCHEMAS), "judge_model": judge_model}
    manifest_hash = hashlib.sha256(
        json.dumps(manifest_src, sort_keys=True).encode()).hexdigest()
    return {"checked_at_ms": int(time.time() * 1000), "probes": probes,
            "manifest_hash": manifest_hash, "manifest": manifest_src,
            "summary": {"pass": sum(1 for p in probes if p["status"] == "pass"),
                        "warn": sum(1 for p in probes if p["status"] == "warn"),
                        "fail": sum(1 for p in probes if p["status"] == "fail")}}
