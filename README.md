# Kyoudai

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

A **self-improving local AI agent harness** in Python (stdlib only, ≥3.11). Kyoudai runs long-horizon coding/agent tasks inside a governed daemon — with a hash-chained ledger, tiered tools, an independent judge, and its own browser — and it can **update itself**: skill drafts and changes are proposed, evaluated in shadow, and promoted only through tiered human gates into a content-addressed store.

Its memory is **Ichi** — an Obsidian-style brain: facts, preferences, task outcomes and notes as graph entries with directed links, encrypted at rest in the vault, with secret-shaped text redacted on write so credentials never enter the brain.

## Highlights

- **LoopKernel** — shadow workspaces, kill-9 recovery, queue, token budgets, loop/stall detection; config frozen (hash-bound) per task
- **Governed self-update** — tier A draft-only skills, tier B human-approved applies with shadow eval + judge, tier C safety-plane changes require the full battery (doctor pass, ledger verify, corpus pass, author ≠ approver). Promotion is CAS-pointer-only and ledgered; live files change only through the human diff gate
- **Hash-chained ledger** — commit-before-act intents; every consequential step is recorded before it runs
- **Judge + LoopSupervisor + Doctor v2** — independent model verdicts (fail-open to the human gate), stall/oscillation supervision, 17 health probes (D00–D16)
- **Tiered tools** — read/edit/write/bash (sandboxed), repo_map / code_search / context_pack / symbol_search / call_graph / repro_first, MCP stdio gateway
- **Kyoudai Browser (ours)** — tabs, omnibox, DDG search, DNS-pinned fetching with egress denial, DOM/text perception only (no screenshots to the model, ever), agent cursor + lease/takeover
- **Ichi brain** — graph memory over the append-only task memory; encrypted at rest via the vault when a passphrase is set, locked-not-reset when unreadable
- **Skill Forge** — memory drafts skills; eval-gated before anything is promoted
- **Campaigns, cron, triggers, marketplace** — scheduled and event-driven runs with the same governance

Locked invariants (see [docs/invariants.md](docs/invariants.md), machine-gated by `tests/test_invariants.py`): no Chromium, no pixels-to-model perception, broker enforces tiers while the brain only proposes, reliability before capability — no new surface ships on fake data.

## Quickstart

```sh
git clone https://github.com/oguntimehinolamide12-lgtm/kyoudai.git
cd kyoudai
python3 -m pytest tests -q          # full suite (267+ tests)
python3 -m harnessd --frozen-check  # verify config parses + hash
python3 -m harnessd                 # daemon on http://127.0.0.1:17841 (UI in ui/)
```

No third-party packages required for the core (Python ≥3.11 stdlib only). Optional host integrations (AT-SPI desktop control, voice) degrade honestly when absent — Doctor probes report what's missing instead of pretending.

## Architecture

```
Daemon (kernel / ledger / CAS / gateway / judge / supervisor / doctor)
  → Tools (tiered dispatcher, browser pilot, desktop, MCP gateway)
  → UI (chat thread, HUD, diff gate, browser pane)
```

Nothing enters the tool surface without a prompt-protocol schema, ledger intents, tests, and a Doctor probe where risky. Roadmap and ground-truth status: [docs/PLAN.md](docs/PLAN.md).

## Layout

```
harnessd/   daemon core: kernel, ledger, CAS, vault, Ichi brain, self-update,
            gateway, judge/supervisor plumbing, doctor, memory, marketplace…
browser/    Kyoudai Browser surface (tabs, pinned fetch, observation)
ui/         chat UI (SSE live tool cards, diff gate, HUD)
ide/        single-textarea IDE surface
demo/       sample repo workspace for trying the harness
tests/      regression + hardening suites, invariants gate
docs/       PLAN (ground truth), HV invariants register, rebuild plan
config.toml frozen per-task config (hash-bound at startup)
```

## Data & safety

Runtime state lives in `data/` (SQLite WAL, vault, CAS blobs, `api.token`, db keys) — **gitignored, never commit it**. The vault encrypts secrets at rest when `KYOUDAI_VAULT_PASSPHRASE` is set (or via the desktop keyring); Ichi secret-redacts on write. Treat your local `data/` directory as sensitive: if it was ever shared, rotate `api.token` and the db key.

## Components & manuals

Major parts also live as standalone repos, each with its own manifest and manual: [Ichi](https://github.com/oguntimehinolamide12-lgtm/ichi) (graph-memory brain, MCP server — [manual](https://github.com/oguntimehinolamide12-lgtm/ichi/blob/master/MANUAL.md)), [Kyoudai Browser](https://github.com/oguntimehinolamide12-lgtm/kyoudai-browser) (agent-first browser + MCP server — [manual](https://github.com/oguntimehinolamide12-lgtm/kyoudai-browser/blob/master/MANUAL.md)), [Vault](https://github.com/oguntimehinolamide12-lgtm/kyoudai-vault), [CAS](https://github.com/oguntimehinolamide12-lgtm/kyoudai-cas), [Ledger](https://github.com/oguntimehinolamide12-lgtm/kyoudai-ledger). Self-update stays bundled with this harness by design. In Photon, Ichi and the Browser also ship as apps (`apps/ichi`, `apps/kybrowser` in the [photon](https://github.com/oguntimehinolamide12-lgtm/photon) repo).

## License

MIT — see [LICENSE](LICENSE).
