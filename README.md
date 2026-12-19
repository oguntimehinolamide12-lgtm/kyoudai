# Kyoudai

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Kyoudai is a local AI agent harness in Python (standard library only, 3.11+). It runs long coding or agent tasks inside a daemon with a hash-chained ledger, tiered tools, an independent judge and its own browser. It can also propose changes to itself: skills and updates are drafted, evaluated in shadow, and only promoted through human approval gates into a content-addressed store.

Memory is handled by [Ichi](https://github.com/oguntimehinolamide12-lgtm/ichi), a graph store for facts, preferences, task outcomes and notes. Secret-shaped text is redacted on write.

## What's in the box

- **LoopKernel**: shadow workspaces, kill-9 recovery, queue, token budgets, loop and stall detection. Config is frozen and hash-bound per task.
- **Self-update**: tier A draft-only skills, tier B human-approved applies with shadow eval and judge, tier C safety changes require the full check battery. Promotion is CAS-pointer only; live files change through a human diff gate.
- **Ledger**: append-only and hash-chained. Intents are written before the action runs.
- **Judge, LoopSupervisor, Doctor**: independent model verdicts that fall back to the human gate; stall and oscillation checks; 17 health probes (D00-D16).
- **Tools**: read, edit, write, bash (sandboxed), code search, repo map, call graph, repro-first helpers, MCP stdio gateway.
- **Browser**: tabs, omnibox, DuckDuckGo search, DNS-pinned fetching, DOM and text perception only. No screenshots go to the model.
- **Ichi**: graph memory over the task log, encrypted via the vault when a passphrase is set.
- **Skill Forge**: drafts skills from memory and evaluates them before promotion.
- **Campaigns, cron, triggers, marketplace**: scheduled and event-driven runs under the same rules.

The invariants are listed in [docs/invariants.md](docs/invariants.md) and checked by `tests/test_invariants.py`.

## Quickstart

```sh
git clone https://github.com/oguntimehinolamide12-lgtm/kyoudai.git
cd kyoudai
python3 -m pytest tests -q          # full test suite
python3 -m harnessd --frozen-check  # check config parses and hashes
python3 -m harnessd                 # daemon on http://127.0.0.1:17841
```

The core needs no third-party packages. Optional host integrations (AT-SPI desktop control, voice) are reported as unavailable by the Doctor when missing.

## Architecture

```
Daemon (kernel / ledger / CAS / gateway / judge / supervisor / doctor)
  -> Tools (tiered dispatcher, browser pilot, desktop, MCP gateway)
  -> UI (chat thread, HUD, diff gate, browser pane)
```

Nothing reaches the tool surface without a prompt-protocol schema, a ledger intent, tests, and a Doctor probe where relevant. Roadmap and current status: [docs/PLAN.md](docs/PLAN.md).

## Layout

```
harnessd/   daemon core: kernel, ledger, CAS, vault, Ichi brain, self-update,
            gateway, judge/supervisor, doctor, memory, marketplace
browser/    browser surface (tabs, pinned fetch, observation)
ui/         chat UI (SSE tool cards, diff gate, HUD)
ide/        single-textarea IDE surface
demo/       sample workspace
tests/      regression and hardening suites, invariants gate
docs/       PLAN, invariants register, rebuild plan
config.toml per-task config (hash-bound at startup)
```

## Data and safety

Runtime state lives in `data/`: SQLite WAL files, vault, CAS blobs, `api.token`, db keys. It is gitignored. Do not commit it. If you set `KYOUDAI_VAULT_PASSPHRASE`, the vault encrypts secrets at rest; Ichi also redacts secret-shaped text on write. If a `data/` directory was ever shared, rotate `api.token` and the db key.

## Components

These live in their own repos, each with its own manual:

- [Ichi](https://github.com/oguntimehinolamide12-lgtm/ichi): graph memory, MCP server, [manual](https://github.com/oguntimehinolamide12-lgtm/ichi/blob/master/MANUAL.md)
- [Kyoudai Browser](https://github.com/oguntimehinolamide12-lgtm/kyoudai-browser): browser and MCP server, [manual](https://github.com/oguntimehinolamide12-lgtm/kyoudai-browser/blob/master/MANUAL.md)
- [Vault](https://github.com/oguntimehinolamide12-lgtm/kyoudai-vault)
- [CAS](https://github.com/oguntimehinolamide12-lgtm/kyoudai-cas)
- [Ledger](https://github.com/oguntimehinolamide12-lgtm/kyoudai-ledger)

Ichi and the browser also ship as Photon apps in [photon](https://github.com/oguntimehinolamide12-lgtm/photon) (`apps/ichi`, `apps/kybrowser`).

## How this was built

I build with AI coding agents. A model drafts code and commit messages; I review the result, fix what is broken, run the tests, and decide what ships. The public history is squashed because the repo was published after the first working version.

## License

MIT. See [LICENSE](LICENSE).
