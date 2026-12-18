# Kyoudai HV Register — Invariants and Requirements (normative)

This register is the normative record of the harness invariants (`HV-INV-*`)
and requirements (`HV-REQ-*`). A statement here is a contract: the code must
enforce it, or the row's Status must say honestly that it does not yet.

Status values:

- `ENFORCED` — the named anchor mechanism is present in the code path and
  exercises the statement.
- `PARTIAL` — the anchor mechanism is present but a clause of the statement
  is not implemented (the gap is noted in the Enforced by cell).
- `PLANNED` — the named mechanism is absent; the statement is a target.

Every Enforced-by anchor must be a real symbol/string in the named file,
verified by grep. `tests/test_invariants.py` is the machine gate for this
register: it asserts the exact ID set, that each anchor file contains its
anchor substring, and the Chromium-absence scan (HV-INV-11).

## How to change

- **L1 — Editorial.** Typos, formatting, anchor corrections to the real
  symbol, test-anchor additions, and Status evidence notes. No behaviour
  change and no weakening of any statement. `test_invariants.py` must pass.
- **L2 — Behavioural.** Changes behaviour covered by an HV-INV or HV-REQ
  without weakening a safety invariant. Author ≠ approver: a different
  person or agent session must approve. Add or update the test anchor and
  rerun the affected tests before landing.
- **L3 — Safety.** Changes or weakens an HV-INV (ledger chain, tool-intent
  ordering, frozen config, sandbox, loop stop, recovery, human gate,
  perception limits, prompt protocol, CAS evidence, Chromium absence,
  final-answer refinement), or flips a row between PLANNED/PARTIAL and
  ENFORCED. Requires all of: (1) an explicit human flip/approval (the
  author cannot approve their own L3 change), (2) a Doctor check —
  `/api/doctor` plus ledger verification (`/api/ledger/verify`) after the
  change, and (3) a corpus rerun (all batteries under `corpus/`) with the
  results recorded. The Status in this register must be updated to match
  reality in the same change; never inflate a status ahead of the code.

## Invariants

| ID | Statement | Enforced by (file:function) | Test anchor | Status |
|---|---|---|---|---|
| HV-INV-01 | Ledger hash chain never breaks silently; entries from the HMAC cutover seq are key-sealed (plain SHA-256 rechain fails verify; legacy entries keep SHA-256 verify) | `ledger.py:Ledger.verify` (+ `api.py` `/api/ledger/verify` returns 409 on break); key in `kyoudai.db.key` / `KYOUDAI_LEDGER_KEY`, cutover in meta `hmac_from_seq` | test_integrity_fixes | ENFORCED |
| HV-INV-01b | `/api/*` requires token by default (env `KYOUDAI_TOKEN` or auto-generated `<state>/api.token` 0600); tokenless only via explicit `KYOUDAI_ALLOW_TOKENLESS=1` | `api.py:ApiServer._api_gate` | test_security_hardening | ENFORCED |
| HV-INV-01c | Vault passphrase scrubbed from `os.environ` at daemon prime (child processes don't inherit it); `/proc/<pid>/environ` initial block may still show it to same-user readers — keyring custody is the full fix | `vault.py:prime_passphrase_cache` called in `__main__` | test_vault_hardening | PARTIAL |
| HV-INV-02 | Tool intent committed to ledger before execution | `kernel.py:Kernel._run` — `ledger.append("tool.call", ...)` before dispatch | test_core | ENFORCED |
| HV-INV-03 | Frozen config hashed per task, mismatch aborts | `protocol.py:config_hash` + `kernel.py:create_task` (`config.snapshot`); no mismatch-abort comparison found in kernel/protocol | test_core | PARTIAL |
| HV-INV-04 | Sandbox Tier-1: tools run under bwrap, network off unless declared | `tools.py:Dispatcher._bash` (`bwrap --unshare-all`, shadow bind, clearenv; bash only — file tools are path-confined in-process, no declared-network path) | test_core | PARTIAL |
| HV-INV-05 | Identical (tool,args) x3 = LOOP_DETECTED stop | `kernel.py:Kernel._run` (`LOOP_DETECTED` at third identical call) | test_core | ENFORCED |
| HV-INV-06 | Kill-9 resumable from ledger+steps | `kernel.py:Kernel._recover` (expired leases return tasks to queued; never auto-resumes, no thread relaunch or history rebuild from steps) | — (gap: no _recover test yet) | PARTIAL |
| HV-INV-07 | Human gate: worker final never auto-applies; apply is explicit POST | `kernel.py:apply_diffs` + `api.py` `/diffs/apply` POST (final lands in `awaiting_gate`) | test_core | ENFORCED |
| HV-INV-08 | Model perception is text/DOM only, never screenshots/pixels | `browser_pilot.py:BrowserProxyPilot.search/read` (text + links only, no image paths) | test_browser_pilot | ENFORCED |
| HV-INV-09 | Prompt protocol: exactly one Markdown action block per turn, schema-validated, ≤2 repairs | `prompt.py:_validate` + `prompt.py:parse_md_action` + `kernel.py:Kernel._run` repair cap | test_md_protocol | ENFORCED |
| HV-INV-10 | CAS evidence: results/args stored by content hash, ledger holds hashes | `cas.py:Cas.put` + `kernel.py` (`args_cas` / `result_cas` in ledger and steps) | test_core | ENFORCED |
| HV-INV-11 | No Chromium anywhere in tree | absence — `tests/test_invariants.py` scan of `harnessd/*.py` (case-insensitive; no exceptions) | test_invariants | ENFORCED |
| HV-INV-12 | Final answers refined: no raw markdown tables/dumps reach outcomes | `prompt.py:clean_final_text` (applied to the kernel final outcome) | test_md_protocol | ENFORCED |

## Requirements

| ID | Statement | Enforced by (file:function) | Test anchor | Status |
|---|---|---|---|---|
| HV-REQ-01 | Task lifecycle create/run/cancel/gate | `kernel.py:Kernel` | test_core | ENFORCED |
| HV-REQ-02 | Provider failover primary->fallback | `pilots.py:TagflowPilot.turn` (GatewayError -> fallback chain chat) + `gateway.py:TagflowGateway.chat` | test_md_protocol | ENFORCED |
| HV-REQ-03 | Budget: step cap + token cap hard-stop | `kernel.py:Kernel._run` limits (`max_steps` enforced; kernel sums pilot `_usage` tokens and hard-stops (`budget.stop`) or checks a token cap) | test_core | ENFORCED |
| HV-REQ-04 | Doctor health endpoint reports providers | `api.py` `/api/doctor` -> `gateway.py:TagflowGateway.doctor` | — (no test anchor yet) | ENFORCED |
| HV-REQ-05 | SSE live step events | `api.py:_sse` + `kernel.py:Kernel._publish` | — (no test anchor yet) | ENFORCED |
| HV-REQ-06 | Skills listing read-only | `api.py:_skills_list` (GET `/api/skills`, reads only) | — (no test anchor yet) | ENFORCED |
| HV-REQ-07 | Browser tools epoch refs + stale rejection | `browser_pilot.py:BrowserProxyPilot._mint` epoch refs + `dispatch` REF_NOT_FOUND (unknown or stale ref; superseded-epoch refs remain resolvable) | test_browser_pilot | PARTIAL |
| HV-REQ-08 | DiffGate risk explanation per file | `kernel.py:Kernel.diffs` (per-file patch/sha256/additions/deletions/dangerous flag; `risk_level`/`risk_reasons`/`tests` per file) | test_core | ENFORCED |
