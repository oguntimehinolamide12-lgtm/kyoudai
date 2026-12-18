# Kyoudai Harness Plan v3 — ground-truth edition (2026-12-07)

Written after the v0 core build, replacing optimism with an inventory.
Companion: `invariants.md` (HV register), `~/.opencode/plan/harness-plan.md` (v2 design archive).

## Locked invariants (unchanged, user-owned)
1. No Chromium, ever. Our browser surface is Kyoudai Browser (ours).
2. No screenshots/pixels to the model, ever. Perception = DOM/text/metadata refs.
3. Broker enforces tiers; Brain proposes; human flips "done" at the gate.
4. Ledger is hash-chained and commit-before-act; config frozen per task.
5. Reliability before capability: no new surface ships on fake data.

## Ground truth — what is real today
- Daemon core (`harnessd/`, 12 modules): LoopKernel, shadow workspaces, kill-9
  recovery, queue, budgets, loop detection. Tested (267+ tests).
- Judge (independent model call, fail-open to human gate), LoopSupervisor
  (stall/oscillation/bleed), Doctor v2 (D00–D16, 17/17 on this machine),
  manifest hash bound into diff applies.
- Tools: read/edit/write/bash (bwrap Tier-1), repo_map/code_search/
  context_pack/symbol_search/call_graph/repro_first/format_fix,
  browser_search/open/read, desktop_observe/act, MCP stdio transport.
- Browser (ours): tabs/omnibox/DDG-only search, copied+direct pages,
  agent cursor, DNS-pinned fetching with egress denial, observation
  extraction (headings/interactive/partiality), lease/takeover.
- UI live wiring: chat bubbles, live tool cards (SSE), final bubble,
  diff-gate Apply/Fork, HUD live status, ledger/skills/benchmarks live
  sections, browser pane side-by-side, Enter-to-send, notifications poll.
- Corpus: 40 harvested cases, format eval; Meeting lite + cross-exam;
  Kazoku lanes + merge + sequential handoffs; Dex registry; scheduler;
  vault (dev-grade); memory + Skill Forge drafts with eval gate;
  cron; phone/provider/voice/DAP honest probes.

## Ground truth — what is still fake-looking or weak (the trash list)
Known items (audit agents sweeping for the full list; burn down in P0):
- Doctor provider rows previously fabricated trust_score/p95/n — removed 2026-12-07.
- UI: workspace hardcoded to `demo/sample-repo` in api.js (no picker yet).
- UI: Benchmarks/Settings/Doctor views carry mockup chrome around live heads.
- UI: command palette actions are mostly view-switches, not real commands.
- Gateway: routing is primary→fallback only; no cost-based routing/privacy
  router beyond model allowlist.
- Judge: fail-open on timeout (human gate covers), no verdict metrics surface.
- Meeting A/B: harness proven with fake pilots; powered run exposed slow
  real-model calls (waits fixed to 600s; corpus goals are harvested prompts,
  not clean tasks — A/B conclusions need curated tasks).
- Coverage: proxy (matched tests) + optional real run; no coverage.py delta
  tracking against main.
- Desktop: window-metadata mode here; AT-SPI actions need pyatspi host.
- Vault: dev-grade crypto; custody decision (keyring vs env) still open.
- Egress: DNS pinning on our fetcher done; redirect-hop pinning done;
  TLS fingerprint/session cookies not carried on pinned path (documented).

## Target architecture (unchanged, trimmed)
Daemon (kernel/ledger/CAS/gateway/judge/supervisor/doctor) → Tools
(Dispatcher tiers, browser pilot, desktop, MCP) → UI (chat thread, HUD,
diff gate, browser pane). Nothing new enters tools/ without: schema in
prompt protocol, ledger intents, tests, and a Doctor probe where risky.

## Phases (exit criteria are tests, not vibes)

### P0 — De-fake the live surface (now)
Burn down audit findings: no fixture numbers/text reachable in live mode;
workspace picker (localStorage + statusbar); Doctor view reads v2 probes
instead of mockup rows; palette actions wired or removed.
Exit: fixture-audit agents re-run clean; UI walkthrough with harnessd down
shows honest offline states only.

### P1 — Trust core hardening
Judge verdict metrics surfaced (accept/reject rates in Doctor); supervisor
warn actions visible in thread; backup restore drill automated in tests;
ledger verify shown live in Doctor view; token budget per-task override in UI.
Exit: kill-9 + failover + restore drills all in CI suite (green).

### P2 — Codebase intelligence depth
LSP-lite → real language servers for py/js (subprocess, guarded);
coverage delta vs base branch (real % via coverage.py in shadow);
failure fingerprint clusters surfaced in Doctor; blame-aware risk already in.
Exit: corpus tasks show affected-test hit-rate ≥80% on curated set.

### P3 — Teams that ship artifacts
Meeting powered A/B on curated tasks (n≥10, real models, steps+judge compare);
Kazoku conflict-resolution UX (per-file pick lane A/B in DiffGate);
Swarm auto-merge default-on for disjoint lanes.
Exit: meeting beats single-agent steps-to-gate on curated set, or meeting
stays opt-in only (plan kill criterion).

### P4 — Desktop & Dex on a real host
pyatspi present host: element find/actuate with geofence config in UI;
Dex adapters launch+observe loop (terminal/editor/file-manager).
Exit: GUI task suite (focus app, open file, edit, save) passes metadata-only.

### P5 — App surface completion
Benchmarks live mode (real corpus runs, not fake); Settings persist
server-side; task list/fork/resume/recent in UI; palette = real commands.
Exit: every visible control does something real or is removed.

### P6 — Blocked/external (probes ready, waiting on world)
Ladybird: dropped (user decision — our browser is the surface).
Voice (STT backend), DAP sessions (debugpy installed; protocol session next),
phone loop (adb + device), secret-tool custody (host with keyring).

## Non-goals (locked)
Generic chatbot · model training/inference · cloud SaaS/accounts ·
phone companion app · auto-promoted skills · all-skills-always-on ·
bespoke vector DB · screenshot perception · Chromium anything.

## Decisions needed from you
1. Workspace picker: default workspace on fresh UI (demo repo vs last-used)?
2. Judge fail-open vs fail-closed when judge times out (today: fail-open to you).
3. Vault custody: keyring-only strict, or env fallback accepted?
4. Meeting kill criterion: if powered A/B shows no win, keep opt-in or cut?
5. Desktop geofence defaults: allow-all until configured, or deny until set?

## P0 burn-down status (2026-12-07, auditsasjonen complete)
Done: fixture thread removed from live HTML (neutral empty state); approval/ticket/countdown/auto-spawn/deep-link mock JS removed from live copy; HUD header/chip neutral + live body swap at connect; Doctor/DiffGate/Ledger/Skills/Benchmarks fixture bodies hidden behind live sections (Doctor renders real D00–D16 probes, DiffGate renders real diffs+risks+Apply); palette fake TASK/ACTION entries removed; picker metas neutralised; statusbar/quota/badges initial values neutral; Doctor fabricated trust/p95/n zeroed; fake-judge verdict = skipped (never accept); script exhaustion pauses instead of completing; API defaults pilot=tagflow (fake is explicit-only); chat greetings answer instantly (no ticket, no gate); benchmarks judge count excludes fake verdicts; D15 publishes a real probe event; corpus dir resolved independent of state-dir; healthz version cleaned; browser auto-demo-search removed; stray coding-ui copy in kyoudai/ deleted.
Remaining known debt: workspace default "." via localStorage (no picker UI yet); Settings fonts/accents are in-page only; powered Meeting A/B needs a long uninterrupted run (harness waits fixed at 600s; first powered attempt interrupted by de-fake restarts — partial evidence in ledger: pitches produced, judge fail-open on timeout, exec task ran).
