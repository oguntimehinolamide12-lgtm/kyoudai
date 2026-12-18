# Kyoudai Rebuild Plan — from scratch, planned (2026-12-07)

User decision: full rebuild, fresh data, v1 archived untouched at
`kyoudai/archive/v1/` (harnessd, data, browser, plus ui/tests/corpus/
config/scripts still in kyoudai/ root to be archived at step 0).
Nothing new has been written yet. This plan gates all code.

## Why v1 hurt (lessons encoded as rules)
1. Chat became tasks: greetings/math questions entered the coding loop.
   → Intent routing is a first-class, tested subsystem (below), not a patch.
2. Fixture contamination: mockup HTML/JS shipped inside the live UI.
   → UI renders API data only; empty states are honest; no mockup code in
     the new UI tree at all (single clean file, built last, fed by API).
3. Accretion without contracts: defaults faked success (fake pilot,
   fake judge accepts, fabricated metrics).
   → Defaults are real; fake paths exist only in tests and are labelled.
4. Shared-connection races + step-ID collisions.
   → One DB lock discipline; judge/supervisor records get their own
     allocated sequence (see kernel design).

## Architecture (v2)
- `protocol` — canonical JSON, hash, typed envelope + errors. Single source.
- `ledger` — SQLite: ledger_entries (hash chain), tasks, steps
  (seq allocated per task by kernel counter, judge rows are separate
  kind with own seq), config_snapshots, leases, meta. One RLock around
  ALL connection use (kernel goes through ledger lock).
- `cas` — content-addressed blobs.
- `intent` — classify(goal) -> chat | chat_q | task | ambiguous.
  chat: canned greeting path. chat_q: local arithmetic, else ONE bounded
  model call. task: full loop. ambiguous: ticket + clarify endpoint.
  Chat intents never shadow-copy a workspace; never block the pump queue
  (chat priority in pump selection).
- `kernel` — queue (concurrency from config), budget governor (token sum),
  loop detection, supervisor (stall/oscillation/bleed, dead-man ledger),
  judge hook (separate model; fake/skipped never recorded as accept),
  diff gate + apply with manifest hash, backup/verify.
- `gateway` — chat + breakers + typed HTTP errors; routing: primary →
  fallback on provider errors only; privacy allowlist clamp.
- `pilots` — TagflowPilot (prompt protocol). FakePilot lives in tests only.
- `prompt` — system prompt with scope/style rules + tool schemas registry
  (single source feeding prompt text, validation, and dispatcher).
- `tools` — Dispatcher: read/edit/write/bash (bwrap Tier-1, network needs
  Tier-2 grant), repo_map/code_search/context_pack/symbol_search/
  call_graph/repro_first/format_fix (from `intel`).
- `intel` — repo map, hybrid search (RRF), context packs (abstaining),
  symbol graph + call graph (py/js/ts/go/rs), fingerprinting, flaky scan.
- `browser_pilot` + our browser server (`browser/`): search/read/open with
  epoch refs, observation (headings/interactive/partiality), lease +
  takeover, credential redaction. Server: DDG-only searchpage copy,
  read+observation extraction, suggest, framecheck, egress guard +
  DNS pinning (re-resolved every hop, no fallback on policy).
- `doctor` — D00–D16 measured probes + manifest hash. No fabricated fields.
- `memory`/`forge` — episodic JSONL, recall, Miner patterns, skill drafts
  with structural shadow-eval (labelled structural_only) + corpus gate.
- `mcp` — stdio JSON-RPC gateway, hash-pinned registration, drift suspend,
  image stripping, browser-automation rejection.
- `desktop` — probe/observe/act (window focus behind geofence), pyatspi
  element actions when present, app adapters. Metadata only, no pixels.
- `phone`/`providers`/`voice`/`dap` — honest probes + scoped adb ops.
- `cron` — 5-field parser for scheduler jobs.
- `api` — tasks/events(SSE)/diffs/doctor/ledger/verify/backup/clarify/
  meeting/kazoku/dex/jobs/notifications/browser-lease/phone/providers/
  voice/dap/flaky/benchmarks/vault. Defaults: pilot=tagflow everywhere.
- `ui/` — ONE clean index.html (+api.js): chat column (bubbles, live step
  cards, final bubble), composer pinned bottom (direct flex child),
  Enter-to-send, browser pane (toggle/resize/expand/iframe), side views
  (Doctor/Ledger/DiffGate/Skills/Benchmarks) rendered ONLY from API data,
  statusbar with workspace picker (persisted), notifications poll.
  No mockup code. Empty states honest.

## Build order (test-first per step; no step starts before previous is green)
0. Archive remaining v1 dirs (ui/tests/corpus/config/scripts/demo) -> archive/v1.
1. protocol + ledger + cas (+chain/verify tests). Gate: chain tamper test.
2. intent + kernel skeleton: chat/chat_q/ambiguous paths, queue pump.
   Gate: "hi" instant greeting; arithmetic answered locally; vague -> ticket.
3. gateway + pilots + prompt + tools (tiers). Gate: stub-gateway task loop,
   repair path, plan-mode block, budget hard-stop.
4. kernel full: supervisor, judge, diffs+apply+manifest, backup/verify.
   Gate: judge accept/reject/skipped paths; backup verify round-trip.
5. intel tools wiring. Gate: search/symbols/callgraph on fixture repos.
6. doctor v2 probes. Gate: 17/17 on this machine, no fabricated fields.
7. browser server + app (ours): search/read/observe/cursor/pin/egress.
   Gate: e2e search+read+click-through in-tab; egress denial test.
8. browser_pilot + lease/takeover + observation consumption.
9. UI single-file app. Gate: walkthrough script (send hi, ask maths,
   run bash task, open browser pane, doctor view) with screenshots.
10. memory/forge, mcp transport, desktop actuation, phone/providers/
    voice/dap probes, vault keyring store.
11. meeting (cross-exam) + A/B harness, kazoku merge/handoffs/swarm,
    dex adapters, scheduler+cron, notifications.
12. Powered verification sweep: real-model tasks, powered meeting A/B
    (n>=3, uninterrupted), doctor 17/17, backup drill, ledger verify.

## Carry-over decisions
- Python stdlib only, loopback ports 17841/17841->7613/17841 keep.
- Corpus cases: copy into tests/fixtures as eval assets (not live paths).
- config: fresh v2 config (judge/supervisor/tiers/privacy/desktop/providers).
- Data: fresh ledger/CAS (user decision). v1 archived, never migrated.

## Non-goals (locked)
Chromium · screenshots-to-model · Ladybird fork (ours is the browser) ·
generic chatbot · auto-promotion of skills · fabricated metrics.
