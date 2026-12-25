# mcp-pacemaker — roadmap

Tracks the work to make pacemaker wire *any* MCP host (editors **and** CLIs), support
one-shared-bridge **and** bridge-per-host topologies, and serve multiple concurrent agents
efficiently.

## 2.0.0 pooling compatibility gate

Permanent CI gates cover only **1.3.0 ↔ 2.0.0** with immutable 1.3.0 source and the packed
2.0.0 candidate, not mock backends. CLI/API pairs run on Windows/Linux/macOS, Node 20/22;
built dashboard pairs run once on Linux Chromium, including an actual old-tab bridge restart.
See [scope, limitations and local commands](../CONTRIBUTING.md#real-version-compatibility-gates).
This is not a claim about other minor versions or unfinished-transaction downgrades.

## Goal
Auto-detect **every installed MCP host** on the machine — VS Code, Cursor, Claude Desktop,
Claude Code, Copilot CLI, Codex CLI, Gemini CLI — and wire each to a pacemaker bridge over one
universal transport, with the bridge centralizing auth. A one-shot CLI (`copilot -p "…"`) hits a
warm, pre-authenticated server instead of cold-spawning one per run.

## Principles
1. **Hosts are data, not branches** — a host-adapter registry replaces per-host switches.
2. **One universal transport** — wire every host to the bridge's Streamable HTTP endpoint
   `http://127.0.0.1:<port>/<name>/mcp`. It's the modern MCP standard and the only remote
   transport Codex supports. No per-host transport logic.
3. **Bridge owns auth** — hosts talk to the bridge unauthenticated over loopback; the bridge
   injects the real token. Zero per-host auth config.
4. **Safe writes** — `.bak` before every rewrite; prefer a host's native `mcp add` where
   hand-editing its config is risky.

## Bridge topologies — both supported
| Topology | Meaning | State |
|---|---|---|
| **Shared bridge** | all hosts point at one bridge (one port, one `servers.json`) | every host row has the same `port` |
| **Bridge-per-host** | each host gets its own bridge (own port, own config) | host rows have different `port`s |
| **Mix** | two hosts share a port; a third is isolated on another | rows grouped by `port` |

This falls out of a **per-host state model** where each wired host records its own `port`.

### State model (`~/.mcp-pacemaker/state.json`)
```jsonc
{
  "hosts": [
    { "id": "vscode",      "path": ".../Code/User/mcp.json",     "port": 8791, "wiredAt": "…", "servers": ["…"] },
    { "id": "copilot-cli", "path": "~/.copilot/mcp-config.json", "port": 8791, "wiredAt": "…", "servers": ["…"] },
    { "id": "claude-code", "path": "native (claude mcp)",        "port": 8792, "wiredAt": "…", "servers": ["…"] }
  ]
}
```
A legacy single-host `{client,path,port,servers}` is read and folded into `hosts[]`.

## Host capability matrix
| Host | Config file | Format | Key | HTTP entry | Native add | Wiring |
|---|---|---|---|---|---|---|
| VS Code | `…/Code/User/mcp.json` | JSON | `servers` | `{type:http,url}` | — | direct edit |
| Cursor | `~/.cursor/mcp.json` | JSON | `mcpServers` | `{url}` | — | direct edit |
| Claude Desktop | `claude_desktop_config.json` | JSON | `mcpServers` | `{url}` | — | direct edit |
| Claude Code | `~/.claude.json` / `.mcp.json` | JSON | `mcpServers` | `{type:http,url}` | `claude mcp add --scope user --transport http` | native shell-out |
| Codex CLI | `~/.codex/config.toml` | **TOML** | `[mcp_servers.<n>]` | `url="…"` (streamable only) | stdio-only | TOML edit |
| Gemini CLI | `~/.gemini/settings.json` | JSON | `mcpServers` | `{httpUrl}` | `gemini mcp add --transport http` | native / JSON merge |
| Copilot CLI | `~/.copilot/mcp-config.json` | JSON | `mcpServers` | `{type:http,url}` | `copilot mcp add` | direct edit / native |

Gotchas: Codex is TOML + streamable-only; Gemini uses `httpUrl` not `url`; Claude Code's
`~/.claude.json` is large and stateful, so use `claude mcp add`.

## Multi-agent / concurrency
The bridge isolates per session (child keyed by session id, responses routed per JSON-RPC id), so
multiple hosts/agents coexist with no cross-talk, and HTTP servers share the token cache.

- **Sharing policy** per server: `isolated` (default) · `pool` (bounded warm pool) ·
  `shared` (one initialized child for compatible stateless tools sessions in 1.3.0).
- **Concurrency caps** so agent fan-out can't exhaust the machine.
- **Keep-warm linger** = `pool` with `minWarm`; idle children are reaped.
- **Per-agent observability** — `clientInfo` captured at `initialize`, surfaced per server.

## Delivered
| Phase | Scope |
|---|---|
| **C0** | host-adapter registry + multi-host/multi-bridge state model |
| **C1** | Gemini + Copilot CLI adapters (JSON); `clientInfo` session tagging |
| **C2** | Claude Code (native) + Codex (TOML) |
| **C3** | multi-host wizard; doctor/status/emit/uninstall iterate all hosts |
| **C4** | multi-agent observability + opt-in idle reaper |
| **A** | resource controls (`MCP_MAX_SESSIONS_PER_SERVER`, per-server `maxSessions`) |
| **B** | multi-bridge lifecycle (`start`/`stop` by port, per-port autostart) |
| **C** | keep-warm pool (`sharing:"pool"` + `minWarm`) |
| **E1** | expanded tests + CI (controls, adapters/TOML, TUI) |
| **E2** | cross-host test — two CLI hosts on one bridge, attributed by `clientInfo` |

---

# Backlog

## Release track
| # | Item | Detail |
|---|---|---|
| **B1** | Publish polish | `homepage` + `bugs` in `package.json`; tag `v1.0.0`; CHANGELOG |
| **B2** | npm publish | Optional — only shortens `npx github:<owner>/mcp-pacemaker` to `npx mcp-pacemaker` |

### Version plan
| Release | Contents | State |
|---|---|---|
| **1.1.0** | Active health probing + config hot-reload | shipped |
| **1.2.0** | Cold-start measurement, spawn gate, warm-pool correctness, health semantics, restart reporting | shipped |
| **1.3.0** | **B21** process counters, **B18** safe pooling changes, **B19** one-click controls, **B20** unified pre-warming view in UI/CLI, **B10** logs CLI, **B6** opt-in shared mode | shipped |
| **2.0.0** | Batched configuration saves and whole-batch Undo/Cancel, ordinary-account Windows saves with inherited auditing, patched TOML parser | ready for release |

The 2.0 major version identifies the incompatible pooling-save protocol and completion
semantics. Release gates include actual 1.3.0/2.0.0 client pairing, isolated upgrade and recovery,
safe downgrade after resolving transactions, ordinary-account Windows execution, and the
exact release commit passing the Linux/macOS/Windows CI matrix. Existing 1.3.0 releases and
tags remain unchanged.

`B10` and `B6` were originally slated for 1.2.0. 1.2.0 was taken by unplanned work that came out
of running the live bridge — a pool that had silently stopped refilling, and a cold start nobody
was measuring. Both were worth shipping first; neither was on the plan. Recorded here so the slip
is visible rather than quietly renumbered.

`B6` targets session churn by retaining one initialized process across compatible stateless
sessions. Pooling still launches a separate child per session. Shared-mode savings must be
measured with aligned process-counter deltas and identical workloads, not inferred from
historical session counts or assumed client/server compatibility.

### 1.3.0 delivery gates

All six items belong to this release. Local implementation checkpoints are not separate
releases or permission to publish incremental commits to `main`. Keep one unpublished release
change until the complete scope is ready; tag only after the exact final commit passes the
Linux/macOS/Windows CI matrix.

1. **B21 baseline:** count actual process launches independently of latency samples, including
   warm starts, classic SSE, recycle and resume. Identify each measurement interval. Keep real
   local server data outside the repository and compare deltas from matching intervals.
2. **B18 configuration transaction:** only pooling settings may be changed. Require the existing
   admin nonce, validate limits, back up before writing, preserve unrelated JSON, reject stale
   revisions, and make undo conflict-safe. Apply the edit even with file watching disabled.
3. **B19 one-click control:** show the requested warm count and resident-process cost before
   activation. A click is approval; a recommendation is not. Report failures in the UI.
4. **B20 consolidated view:** show all stdio candidates and already-pooled servers in both the
   dashboard and CLI. Include latency evidence, process totals, current/target warm count,
   eligibility and explicit enable/disable controls. HTTP proxies are not local spawn candidates.
5. **B10 logs:** support `--follow`, `--since`, `--server` and `--grep`, including multiline log
   records and rotation, without losing or duplicating records.
6. **B6 shared mode:** explicit opt-in, compatible initialization and isolated routing of request
   IDs, progress and cancellation. Define unsupported stateful capabilities before dispatch.
   Handle child exit and credential recycling without replaying tool calls whose outcome is
   unknown. Verify both correctness and reduced launches under identical replayed workloads.

Use focused tests at each checkpoint, demonstrate regression tests fail with the relevant fix
removed from an isolated copy, and investigate every new failure before proceeding. Never use
a throwaway bridge with the production config directory: nonce, session and log files are shared
within that directory.

`B14` socket handoff and `B9` OAuth brokerage are separate, unapproved implementation work.

## Feature backlog
| # | Item | Detail |
|---|---|---|
| **B5** | MCP SDK adoption | Replace hand-rolled JSON-RPC framing with the official SDK. |
| **B6** | `shared` sharing mode | 1.3.0 implementation: [bounded stateless-tools profile](shared-sessions.md), explicit activation and no tool replay. |
| **B9** | Bridge-side OAuth broker | For `auth: none` servers whose resource does not pre-authorize the Azure CLI, so no `audience` token can be minted. The bridge would run the OAuth flow itself and share one credential across clients. Adds a callback listener and refresh-token storage to a 24/7 daemon — needs a threat-model review first. |
| **B10** | `mcp-pacemaker logs` | 1.3.0 implementation: durable log reader, follow, filters and rotation handling. |
| **B11** | Reap orphans from a previous instance | On Windows, force-killing the bridge (Task Manager, `Stop-Process -Force`, a hard reboot) terminates it without running its `SIGTERM` shutdown, so **children it spawned can survive indefinitely** — real servers have no self-destruct, and they hold their ports and credentials. Measured directly with a heartbeat file: after `taskkill /F` on the bridge, a directly-spawned server kept running (the `cmd.exe`-wrapped one did not). The test suite hit the same thing and leaked 24 processes per run until teardown was changed to kill the tree. A Job Object with `KILL_ON_JOB_CLOSE` is the proper fix but needs native code; the pure-Node alternative is to record child pids alongside `sessions.json` and, on startup, kill any that survived — guarded by a command-line match, since Windows reuses pids. |
| **B14** | Zero-downtime restart (socket handoff) | See below. The one remaining reason a bridge restart is visible to a user. |
| **B22** | Upgrading a busy Windows bridge | On Windows, an upgrade from 2.1.0–2.1.3 fails when the old bridge takes more than 10 seconds to end its server processes (11 sessions plus 8 warm processes were enough on the maintainer's machine), and the bridge then stays unavailable until `upgrade --recover`. See [B22–B24](#b22b24--upgrading-a-busy-bridge). |
| **B23** | Upgrading after a pooling change | After any pooling change, applied or cancelled, every upgrade and `--plan` refuses with "Unresolved configuration transaction blocks upgrade". See [B22–B24](#b22b24--upgrading-a-busy-bridge). |
| **B24** | Clearer responses during an upgrade | During an upgrade, the dashboard and every MCP endpoint get a bare 503 text line, so opening or reloading the dashboard shows only "Managed upgrade in progress; retry after the restart." and the page does not reload itself when the bridge is back. See [B22–B24](#b22b24--upgrading-a-busy-bridge). |
| **B25** | Signed record per tool call | Opt-in: emit one signed record for each `tools/call` that passes through the bridge (host, server, tool, request and response digests, timing, outcome), so a third party can verify which tool calls an agent made across hosts. Today the bridge logs session events and errors, not each call. Adds a signing key to a 24/7 daemon — needs a threat-model review first. |
| **B26** | Status and restart when the bridge is down | On Windows, if the launcher, supervisor and bridge all end, for example after `taskkill /f /t /im node.exe`, nothing starts them again until the next logon or unlock, and users have no easy way to see why the bridge is down or to restart it. Design: [restart and status](restart-and-status.md). See [B26](#b26--status-and-restart-when-the-bridge-is-down). |
| **B27** | Rolling back a failed 1.3 upgrade | On Windows, when an upgrade from 1.3 fails after the old bridge has stopped, the rollback can refuse because Windows has given an old process ID to a process of another account. `upgrade --recover` then refuses too, and the bridge stays down. See [B27](#b27--rolling-back-a-failed-13-upgrade). |

### B14 — zero-downtime restart via socket handoff

**Problem.** Session *state* already survives a restart: `sessions.json` plus resume means a client
that keeps using its session id is re-established on a fresh child. What does not survive is the
**connection**. The listening socket dies with the process, so every client gets `ECONNREFUSED`
for the restart window. Some clients — `rmcp`, and Copilot CLI through it — treat a single
connection failure as permanent: they never retry, never resume with `Last-Event-ID`, and never
re-initialize, so the server is dead to them for the life of the session even though the bridge
is healthy seconds later. Restarting for the 1.2.0 upgrade wedged **13 sessions across 3 agents**,
all of which needed a manual MCP reload.

Nothing in the transport spec fixes this: the only recovery path it defines is a client
re-initializing after HTTP 404, and a client that has stopped making requests never sees one.
So the bridge has to stop dropping the socket.

**Mechanism.** Hand the listening socket to the replacement process so the port never stops
accepting.

1. The old process spawns the new one with an IPC channel and sends the live handle
   (`child.send('server', server)`) — the same primitive `cluster` uses. It works on Windows too;
   Node duplicates the socket with `WSADuplicateSocket` underneath.
2. The new process finishes **all** startup first — config parsed, resumable sessions loaded,
   warm pools filled — and only then begins accepting. Accepting before it is ready just moves
   the failure rather than removing it.
3. The old process stops accepting, drains in-flight requests, closes its SSE streams cleanly,
   and exits. Exactly one process accepts at any moment; the handover point is a single explicit
   message, not a race.

**Server children do not transfer.** Their stdio pipes belong to the old process and cannot be
meaningfully passed. They die with it, and each affected session is re-established on a fresh
child by the existing resume path. That is a real cost now that it is measured — 2-7s per server
on this machine — which is why the warm pool had to be correct first: the replacement pays a warm
adoption, not a cold start.

**Prerequisites,** all shipped: session resume (1.0.0), warm-pool refill correctness and the
spawn gate (1.2.0), clean SSE close on shutdown (1.2.0).

**Open questions.** Whether the supervisor or the old bridge owns spawning the successor; how a
failed handover rolls back without leaving the port unowned; whether a client mid-SSE-stream sees
the switch at all.

**Validation.** Restart under live load and assert zero connection refusals, zero client reloads
needed, and every pre-restart session id still served afterwards.

### B22–B24 — upgrading a busy bridge

**Known limitation when upgrading from 2.1.0–2.1.3.** An upgrade makes the bridge turn new
requests away, then asks the running version's supervisor to stop it, and the supervisor waits
10 seconds for it to exit. On Windows the bridge ends each of its server processes with its own
`taskkill /T /F` and waits for each one: one per session of a local (stdio) server that is not
shared, one per warm-pool process and one per shared server. Idle sessions count too: a session
keeps its process until its client ends it, the idle reaper frees it or its server is recycled.
Waiting does not reduce warm processes.

On the maintainer's machine, a stop with 2 sessions and 8 warm processes finished in time, one
with 11 sessions and 8 warm processes took 31 s, and one with about 200 sessions took 3 to 5
minutes. When the stop takes longer than 10 seconds:

- The upgrade fails with "Supervisor did not verify shutdown and its autostart hold", and
  nothing is replaced.
- Clients get 503 until the stop starts. While the old bridge ends its server processes it
  answers nothing, and after it exits nothing listens on the port.
- The supervisor does not start it again, so service comes back only after `upgrade --recover`.

`mcp-pacemaker stop` uses the same stop and can fail the same way; if it does, wait a minute
and run it again. Linux and macOS signal each process without waiting, so they are not expected
to hit this. The stop runs in the version being upgraded *from*, so a fix helps only upgrades
that start from a release that has it.

**Upgrading from 2.1.0.** A 2.1.0 bridge also refuses to upgrade while any session is open
("Active work or unresolved config transaction blocks upgrade") and then answers 503 until
recovery. Run `mcp-pacemaker upgrade --recover --instance <directory> --yes` right away, before
you close any client: closing one can drop its stream, and after a dropped stream, recovery
fails too. A dropped stream also makes a 2.1.0 bridge refuse `--plan` and the upgrade with
"Unresolved configuration transaction blocks upgrade" until it restarts. From 2.1.0, follow
[the 2.1.0 steps](upgrades.md#what-an-upgrade-keeps-and-what-it-ends): close your clients,
restart Pacemaker and upgrade before reconnecting them; then only warm processes count.

**How to upgrade from 2.1.0–2.1.3 safely.**

1. Close the editors and agent CLIs that use the bridge. Leave any you keep open idle until the
   upgrade is done; from 2.1.0, close all of them.
2. Run `mcp-pacemaker top` and wait until the `SESS` column adds up to 2 or fewer. From 2.1.0,
   instead run `mcp-pacemaker stop`, then `mcp-pacemaker start`, and check that `SESS` stays 0.
   To end the sessions of a host that quit without ending them, select the server in `top` and
   press `r` to recycle it, or wait for the idle reaper (`MCP_IDLE_TIMEOUT_MS`, 30 minutes by
   default). The `bridge UP` line of `mcp-pacemaker status` counts only SSE sessions, so it
   reads low.
3. Add up the first numbers in the `WARM` column: those are warm processes, and they count
   too. Up to 8 was fine with 2 sessions. With more, set a lower `minWarm` on those servers in
   `servers.json` by hand (add it if a server has none) and put it back once the upgrade, or
   its recovery, has finished. A hand edit leaves no B23 record; a change from the dashboard or
   `prewarm` does.
4. Run `mcp-pacemaker upgrade --to <exact-version> --plan`. If it says "Backend readiness timed
   out.", wait and run it again. If it refuses with "Unresolved configuration transaction
   blocks upgrade", see the B23 workaround below. Then run
   `mcp-pacemaker upgrade --to <exact-version>`. It first downloads and checks the new version,
   which took 1 to 2 minutes on the maintainer's machine, and only then stops the bridge; keep
   `SESS` at 2 or fewer (0 from 2.1.0) until the upgrade finishes.
5. Reopen the hosts. A host left open may need an MCP reload: some clients, including Copilot
   CLI, do not reconnect after a bridge restart.

If the upgrade still fails with "Supervisor did not verify shutdown and its autostart hold",
run `mcp-pacemaker upgrade --recover --instance <directory> --yes` with the `Directory:` path
that the plan and the upgrade print. Until recovery succeeds, do not edit `servers.json`, end
Pacemaker or any of its server processes, sign out or restart Windows: recovery needs
`servers.json` unchanged and the old supervisor to confirm the stop, and autostart stays held
while the upgrade is unfinished. Recovery starts the previous version again once the old bridge
has exited. If it fails with the same error, the bridge is still ending its processes: wait a
minute and run it again. Once it prints `"status": "rolled-back"`, start again from step 1. On
2026-11-06, ending the bridge's server processes by hand made the supervisor refuse every later
stop, and service came back only after a manual repair.

**B23 workaround.** An upgrade or `--plan` that refuses with "Unresolved configuration
transaction blocks upgrade" is hitting B23 when both of these hold:

- Every entry in `prewarm.batches` at `http://127.0.0.1:<port>/api/status` has a `status` of
  `applied` or `cancelled`, or there are none.
- `servers.json.pooling-transaction` holds one `state-*.json` file (and maybe an `owner`
  folder), and that file shows `"phase":"idle"`.

The pooling store keeps the Undo record of the last pooling change in that folder, and upgrades
treat the folder as an unfinished transaction. Move the folder, and `servers.previous.json` if
there is one (both next to `servers.json`), to another folder; do not delete them. Then run the
plan again. Leave them there and do not change pooling until the upgrade, or its recovery, has
finished; you do not need to put them back. `servers.json` is not changed; only Undo of the
last pooling change is lost. In any other state, do not move the files: a pooling change may
still be in progress.

**Planned fix.**

- **B22:**
  - End all of the bridge's server processes at once instead of one `taskkill` at a time, and
    log each shutdown step. The stop with about 200 sessions ended no process in its first 3
    minutes, and 2.1.1 logs nothing that shows why.
  - Let the supervisor keep waiting while the stop makes progress, up to an overall limit,
    instead of a fixed 10 seconds.
  - If the stop still cannot be verified, wait for the old bridge to exit and start the
    previous version again instead of leaving the service down.
  - Give recovery a way forward after processes were ended by hand, or after a sign-out or
    restart.
  - Make `upgrade --plan` show the open sessions and warm processes and warn when the stop is
    likely to fail, and make the `bridge UP` line of `status` count every session.
- **B23:** treat an idle pooling store that holds only an Undo record as settled, so it no
  longer blocks upgrades, resume or rollback.
- **B24:** during an upgrade, serve the dashboard a page that says an upgrade is running and
  reloads itself when the bridge is back. Answer API requests with a JSON error and MCP
  requests with a JSON-RPC error, and keep the `Retry-After` header the 503 already sends.

Ship B22–B24 in a release after 2.1.3. Upgrades from 2.1.0–2.1.3 still run the old stop, so the
steps above belong in each release's notes until then. B14 would hide the restart from clients,
but the old bridge would still have to end its server processes, so it does not replace B22.

### B26 — status and restart when the bridge is down

**What happened.** On 2026-11-26 the maintainer ran `taskkill /f /t /im node.exe`. The
launcher, the supervisor and the bridge are all node processes, so all three ended at about
16:38, and the bridge stayed down until 17:57. Nothing started it again:

- The supervisor restarts a bridge that exits, but it had ended too.
- The `McpPacemaker-<port>` scheduled task runs only at logon and on unlock. Its action,
  `wscript.exe launcher.vbs`, starts node hidden and exits at once, so Task Scheduler never sees
  node end, and its restart-on-failure setting (3 tries, 1 minute apart) never applies.
- At 17:55 the task was run by hand. The launcher then took 2 min 21 s before it started the
  supervisor, because it first reads and hashes all 4,875 package files. It used at most 3.3 s
  of CPU in that time, and the same check takes 3 to 5 s when the files are cached, so most of
  the time went to reading the files.

**What users can do today.**

- The dashboard is served by the bridge, so it is down too, and MCP clients only see failed
  connections.
- `mcp-pacemaker status` prints `bridge DOWN on :<port>  (start with "mcp-pacemaker start")`,
  with no time and no reason.
- `mcp-pacemaker start` prints nothing until the bridge answers, and all package files are read
  and hashed three times before the bridge starts. The maintainer's machine, installed as 1.3
  and upgraded, has no `mcp-pacemaker` command on the PATH at all.
- Running the task by hand (`schtasks /run /tn McpPacemaker-<port>`) started it again; locking
  and unlocking the session runs the same task. The docs do not name the task or say to run it,
  and neither way shows any progress.

**Design.** The full design, with mock-ups, is in [restart and status](restart-and-status.md).
In short:

- A small native keeper, not a node process, becomes the task's action. It waits on the
  supervisor and starts the bridge again within seconds when it ends without a stop, and it
  leaves a stop or an unfinished upgrade alone. The task's trigger repeats every 5 minutes, so
  the keeper comes back if it is ended too.
- One launcher per instance, and it checks only the files a start uses: 19 modules, three native
  helpers and the dashboard's files, instead of all 4,875.
- Anyone can see and restart it: one notification per incident, an mcp-pacemaker entry in the
  Start menu, and a `status` that says what is wrong and the command that fixes it, with
  `mcp-pacemaker restart` beside it.
- The fixed version moves existing installs over the first time it starts, because upgrades
  never touch the task or the launcher.
- On macOS and Linux, a supervisor that a signal ends without a Pacemaker stop is restarted.

B14 would not help here: a killed bridge has no socket to hand over, so clients that do not
reconnect still need an MCP reload.

### B27 — rolling back a failed 1.3 upgrade

**What happens.** When an upgrade from 1.3 fails after the old bridge has stopped, the upgrader
stops the new version and checks that the old processes are gone before it restores 1.3. On
Windows it opens each old process ID to check. If Windows has since given that ID to a process
the user cannot open, such as one of another account, the check cannot confirm that the old
process is gone, and the rollback refuses. By then the upgrade has recorded that the rollback
started, and `upgrade --recover` refuses from that point on, even after the other process ends.
The bridge stays down and needs a manual repair.

The upgrade makes the same check just before it starts the new version, so a reused process ID
is enough on its own to cause this. It should still be rare. It was found in tests.

If it happens, keep the instance directory and the `legacy-upgrade` folder next to
`servers.json`. They hold the upgrade's journal and its backups of the 1.3 scheduled task, CLI
and configuration.

**Planned fix, in a release after 2.1.3.**

- When a process cannot be opened, read its creation time from the system process list, as the
  upgrade already does for child processes. A process created later is not the old one.
- Check that the old processes are gone before recording that the rollback started, so
  `upgrade --recover` can try again.

## Shipped
| # | Item | Where |
|---|---|---|
| **B3** | Bridge-side scheduled recycle | per-server `recycleMinutes`, `MCP_RECYCLE_MINUTES` |
| **B3a** | Autostart parity | OS auto-start (`autostart/`) + supervisor + warm pooling |
| **B4** | Retire `vscode-extension/` | removed — see the decision record below |
| **B7** | Concurrency queue | `awaitSlot`, `MCP_QUEUE_TIMEOUT_MS`; over-cap requests queue briefly instead of `503` |
| **B8** | Surface `warm` in the TUI | `WARM` column in `mcp-pacemaker top` |
| **B12** | Config hot-reload | `mcp-pacemaker reload`, `POST /admin/reload`, `MCP_CONFIG_WATCH`; diffed so unchanged servers keep their sessions |
| **B13** | Server health | `health` in `/api/status`, `doctor`, `top` and the dashboard; optional probing via `MCP_HEALTH_INTERVAL_MS` |
| **B15** | Cold-start measurement + pooling advice | p50/p95/max spawn time per server in `/api/status` and the dashboard; `doctor` recommends `sharing`/`minWarm` sized from observed concurrency. Advice only — pooling is never enabled automatically, since a warm pool costs a resident process per slot |
| **B16** | Cold-start concurrency gate | `MCP_MAX_CONCURRENT_SPAWNS`; package-manager-backed servers share one cache and corrupted it when started together (`npm error code ECOMPROMISED` from 17 simultaneous `npx` invocations) |
| **B17** | Warm-pool correctness | Refill after an unattended child exit (a pool could drain to empty and stay there), refill toward target in one pass instead of one child per take, and stop double-counting failures for pooled servers |

---

# Decision record — the editor companion was retired

`vscode-extension/` has been **removed**. This section records why, so the question is not
reopened from scratch.

## What it did

The companion did two independent jobs, and retiring it required parity on **both**:

| Job | What it did | Scope |
|---|---|---|
| **Autostart** | called the editor's "start MCP server" command for each configured id, a few seconds after startup | every bridged server |
| **Recycle** | stop, pause, start on a timer | only servers holding their own interactive token |

**Recycle** existed because some MCP servers hold an interactive OS-broker token acquired once
via a desktop sign-in. The running process cannot re-authenticate headlessly and goes stale after
roughly a day, while a freshly spawned process re-acquires silently from the broker cache. The
only known fix is to force a fresh process on a timer.

A stdio-to-SSE bridge that ties child lifetime to the connection cannot do that alone: the child
dies when the stream closes, so something has to make the *client* drop and reopen — and only
in-editor code could. Hence a companion.

## Why it is no longer needed

**Recycle** moved into the bridge. Because an unknown session id is now transparently
re-established (`resumeSession`), replacing a child no longer disturbs a connected client, so the
bridge recycles on its own timer — headless, and for every host rather than one editor.

**Autostart** turned out to be unnecessary. The companion was written when servers were stdio
children the editor had to spawn and interactively authenticate. Under pacemaker every server is
a remote (`sse` / `http`) entry and the bridge holds the auth, so editors connect lazily on first
tool use. OS auto-start keeps the bridge itself up, and warm pooling absorbs the cold start.

## What was rejected

- **Keeping an autostart-only companion** — proven, but still editor-only and still a sideloaded
  component that does nothing when the editor is closed.
- **Adopting it as a supported optional extra** — turns "retire the companion" into "own the
  companion" permanently.

## Related external issue

Some VS Code builds auto-stop MCP servers after tool discovery
([microsoft/vscode#327970](https://github.com/microsoft/vscode/issues/327970)). While that is
live, any client-side lifetime assumption on VS Code is unreliable — an additional reason the
recycle is server-side rather than driven by the editor.

The companion source is preserved in git history if it is ever needed again.
