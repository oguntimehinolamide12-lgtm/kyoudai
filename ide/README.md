# Tinsel IDE — Kyoudai (scaffold)

Kyoudai's own IDE, last-phase scaffold. Single-file vanilla HTML/CSS/JS:
no build step, no dependencies, no frameworks. It is meant to be served by
the daemon later; until then it works opened directly and talks to the
daemon by the absolute URL `http://127.0.0.1:17841`.

Nothing here fakes data. Every fetch is guarded: if the daemon is
unreachable, returns an error, or returns a shape the scaffold does not
recognise, the UI says so explicitly instead of showing placeholder/mock
content as if it were real.

## How to open it

Any one of:

- Open `ide/index.html` directly in a browser (file:// works — all daemon
  calls use the absolute loopback URL).
- Serve the folder statically, e.g. from this directory:
  `python3 -m http.server 8000` then open `http://127.0.0.1:8000/`.
- Later: served by the Kyoudai daemon itself (not yet wired up).

The daemon must be running for connection-dependent features. If it is not,
the status bar and panels show `daemon: unreachable` and the output panel
logs the failed request. That is the honest state, not an error in the page.

Check the scaffold with: `node smoke.mjs` (verifies the file exists and
contains the required element ids; non-zero exit on failure).

## Layout

Demure UI law: true-black background (`#000`), flat hairline borders
(`#262626` family), rectangular controls (`border-radius: 0`),
monospace accents, no gradients, no glow/neon, no emojis. All colours are
CSS variables in `:root` in `index.html`.

```
┌────────────────────────────────────────────────────────────────┐
│ top bar: TINSEL IDE · Kyoudai · daemon addr · Agent button     │
├──────────┬──────────────────────────────────┬──────────────────┤
│ Explorer │ Editor (tabs + line numbers)     │ Kyoudai Agent    │
│          │                                  │ (toggleable)     │
├──────────┴──────────────────────────────────┴──────────────────┤
│ Problems / Output (doctor counts + timestamped log)            │
├────────────────────────────────────────────────────────────────┤
│ status bar: Ln/Col · file · save state · daemon state          │
└────────────────────────────────────────────────────────────────┘
```

- **Left — Explorer.** Workspace path input + Open button. Open probes
  `/healthz`, then requests `GET /api/files?path=<workspace>`. There is no
  file-listing endpoint yet (verified at scaffold time: the daemon returns
  404 for `/api/files`), so the pane shows
  "File listing endpoint not available yet — daemon: connected/unreachable"
  based on the real `/healthz` probe, and fabricates nothing. If a future
  daemon returns 200 with an `entries`/`files`/`children`/`tree` array, the
  names are listed (clicking one explains that file-open is not available
  yet — see Limitations).
- **Center — Editor.** Tab bar plus a textarea editor with a synced
  line-number gutter (scroll position mirrored from the textarea). Tabs are
  *scratch buffers held in memory only* (New scratch button): there is no
  file-read endpoint yet, so no real files can be opened. Each tab keeps its
  own in-memory content; contents are lost on reload. `Tab` inserts two
  spaces.
- **Status bar.** Cursor line/col (live, from the textarea selection), the
  active tab name (or "no file open"), save-state notices, and the real
  daemon connection state (re-probed against `/healthz` every 15 s).
- **Bottom — Problems / Output.** `GET /api/doctor` counts only
  (`doctor: pass N · warn N · fail N`, from `summary` or computed from
  `probes`), plus a timestamped log of every guarded request and its
  outcome, including failures.
- **Right — Kyoudai agent sidebar** (`id="agent-sidebar"`, toggleable).
  Goal textarea + workspace dir input (kept in sync with the Explorer path)
  + Send button → `POST /api/tasks {goal, workspace_dir}`. On success it
  polls `GET /api/tasks/<id>` every 2 s until a terminal status
  (`awaiting_gate`, `done`, `failed`, `paused`), then stops and shows the
  outcome text (`outcome`, `next_action`, `step_count` when present).
  Polling can be stopped manually; a fetch failure stops polling and says
  so. A "Recent tasks" list (`GET /api/tasks`, newest first as returned,
  max 8) can be refreshed; clicking an entry polls that task.

All daemon-returned strings (file names, goals, outcomes) are inserted via
`textContent`, never as HTML.

## Keyboard shortcuts

| Shortcut       | Behaviour |
|----------------|-----------|
| `Ctrl+Alt+A`   | Toggle the agent sidebar (per product spec). Also the Agent button in the top bar. |
| `Ctrl+S`       | Default prevented. Shows exactly: `save via agent/diff gate — direct write disabled in scaffold` (status bar + output log). There is deliberately no direct write path in the scaffold. |
| `Ctrl+Enter`   | In the Goal box: send the task. |
| `Tab`          | In the editor: insert two spaces. |
| `Enter`        | In the Workspace path input: same as Open. |

Note: `Ctrl+Alt+A` is matched on both `e.key` and `e.code === "KeyA"`,
because some layouts/OSes report a different `e.key` with Alt held.

## Backend endpoints used

Base: `http://127.0.0.1:17841` (absolute; the page never assumes it is
served by the daemon).

| Endpoint | Used for |
|----------|----------|
| `GET /healthz` | Real daemon probe: status-bar/topbar state, version string when present. On load and every 15 s. |
| `GET /api/doctor` | Problems/Output header: pass/warn/fail counts only. |
| `GET /api/files?path=<workspace>` | Attempted file listing on Open. Currently 404 (no endpoint yet) → honest "not available yet" message. Shape-tolerant if it ever returns 200. |
| `POST /api/tasks` `{goal, workspace_dir}` | Send task from the agent sidebar. Extracts `task_id` from `task_id` / `id` / `task.task_id` / `task.id`; if none is present it says so and does not poll. |
| `GET /api/tasks/<id>` | Poll every 2 s after send (or after clicking a recent task) until terminal. Renders `status`, `outcome`, `next_action`, `step_count`. |
| `GET /api/tasks` | Recent-tasks list in the sidebar. |

Not used in this scaffold: `GET /api/providers/connections` (listed in the
daemon API context, but the IDE shell has no providers pane yet).

Request timeout is 5 s (10 s for `/api/doctor`); a timeout renders as an
explicit failure line, never as data.

## Limitations (honest)

- **No real file open/read.** There is no daemon file-listing or file-read
  endpoint yet (`GET /api/files` → 404 at scaffold time). The Explorer can
  only report that, and editor tabs are therefore scratch buffers in memory
  only — nothing is read from or written to disk, and reload loses them.
- **No save.** `Ctrl+S` is intercepted with the diff-gate notice above;
  there is no write path until the diff gate exists.
- **No diff-gate apply UI yet.** Tasks that reach `awaiting_gate` are shown
  as terminal for polling purposes; approving/applying a diff is not wired
  in this shell.
- **No LSP, no syntax highlighting, single textarea editor.** Line numbers
  are a gutter over one `<textarea>`.
- **Workspace default path** defaults to `.` (the Kyoudai checkout); it is a
  plain editable text input and nothing is assumed about it server-side.

## Roadmap / TODO

- [ ] Real file tree endpoint on the daemon (e.g. `GET /api/files?path=…`
      with a stable shape) + nested expand/collapse in the Explorer.
- [ ] File read endpoint + open-real-file tabs (dirty state per file,
      encoding/newline handling, large-file guardrails).
- [ ] Diff gate apply: surface `awaiting_gate` task diffs in the editor,
      approve/reject, and route `Ctrl+S` through the agent/diff gate
      instead of the scaffold notice.
- [ ] LSP hooks: diagnostics into Problems, hover/go-to-definition via a
      daemon-mediated language server bridge.
- [ ] Serve `ide/` from the daemon (same origin), then drop the absolute
      URL fallback.
- [ ] Providers pane using `GET /api/providers/connections`.
- [ ] Persist scratch tabs / session state (localStorage) once the shell
      is beyond scaffold.
- [ ] Resizable panes and remembered sidebar state.

## Files

- `index.html` — the whole IDE shell (markup, CSS, JS inline).
- `README.md` — this file.
- `smoke.mjs` — tiny Node check: `index.html` exists and contains the ids
  `agent-sidebar`, `editor`, `file-tree`, `statusbar`.
