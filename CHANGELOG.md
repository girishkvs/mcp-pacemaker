# Changelog

All notable changes to this project are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.1.3] - 2026-12-25

Upgrades to and from 2.1.3 still have three known problems. On Windows the stop can fail on a
busy bridge (B22), after any pooling change every upgrade refuses (B23), and the rollback of a
failed upgrade from 1.3 can get stuck
([B27](https://github.com/girishkvs/mcp-pacemaker/blob/v2.1.3/docs/roadmap.md#b27--rolling-back-a-failed-13-upgrade)).
Before you upgrade, follow the [safe upgrade steps](https://github.com/girishkvs/mcp-pacemaker/blob/v2.1.3/docs/roadmap.md#b22b24--upgrading-a-busy-bridge).

### Added

- An agent plugin for Claude Code and GitHub Copilot CLI. It bundles one skill,
  `skills/mcp-pacemaker/SKILL.md`, that tells the agent which commands only read state
  (`status`, `doctor`, `logs`, `plan`, `emit`), how to look into failing MCP tools, and to ask
  before any command that changes host configuration, auto-start, upgrades or process sharing.
  The manifests are `.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json` and
  `.github/plugin/plugin.json`. The plugin adds no MCP server and nothing to the npm package.

### Fixed

- On Windows, the bridge, CLI commands and upgrades could fail at random with "requires a
  verified ordinary caller ... Observed: HELD_THREAD_CHANGED_OR_EXITED" (or
  `THREAD_SET_CHANGED`, `CONTEXT_QUERY_FAILED_87`). The check takes two snapshots of the calling
  process's threads and refuses if any thread started or ended in between, but Node and Windows
  start and end their own worker threads at any time. When the refusal is for a thread change,
  the check now runs again, up to five times in all. Each run is as strict as before, and every
  other refusal is still final.
- Upgrading a 1.3 install on Windows could warn "Not every process the 1.3 bridge started could
  be confirmed stopped" when every one had stopped. The Windows session processes (csrss.exe,
  wininit.exe, winlogon.exe) name the PID of an smss.exe that exited at startup, and refuse query
  and terminate access to a normal user. When a 1.3 process later got that PID, the upgrade took
  the session process for one of its children, could not open it, and reported it. A process the
  upgrade cannot open is now skipped when the system lists it as older than the 1.3 process whose
  PID it names, since that process cannot have started it.
- On Windows, the Cancel/Undo command that `prewarm` prints for a selected instance, or for paths
  and names with special characters, first made Windows PowerShell scan its installed modules
  ("Preparing modules for first use"), which on a new profile can take longer than the command
  itself. It now starts the CLI without that scan.
- The 2.1.2 `npm run publication:verify-local` rejected every run paired with the published
  1.3.1 peer with "Supporting command vector changed". The 1.3.1 peer runs its original gate
  code, which does not add `safe.directory` to its Git commands, and the 2.1.2 verifier
  expected it on every command. The verifier now expects that original form for the pinned
  1.3.1 source only.
- `npm run publication:local-gate` failed within seconds with Git for Windows 2.56, which ships
  the UCRT64 layout instead of MINGW64 ("no such file or directory ... mingw64\bin"). The gate
  and `npm run publication:verify-local` now use whichever of the two layouts the retained Git
  holds, and refuse a Git folder that holds both or neither.
- `npm run publication:verify-local` also rejected a run whose 1.x source carries the current
  tools, such as 1.3.2 ("Recorded local command timeoutMs differs from the reviewed harness
  budget"). It expected every 1.x suite to record the 25-minute budget of the published 1.3.1.
  The verifier now expects that budget for the pinned 1.3.1 source only.

## [2.1.2] - 2026-10-26

Published to npm on 2026-10-28.

### Fixed

- The bridge no longer crashes when a server exits while a request is being written to it, for
  example when the server restarts mid-request. The write failed with `EPIPE` and nothing
  handled the error, so the whole bridge restarted and calls in flight on every server failed.
  A Streamable HTTP request now gets a "server exited before answering" error, and the bridge
  keeps running.
- A crash after startup now leaves its error and stack in `bridge.log`. They went only to
  stderr, which nothing captures when the bridge runs as a Windows task.
- The offline release verifier (`npm run publication:verify-local`) rejected every 2.1.x local
  gate run with "Supporting command vector changed". The gate binds each Git command to its
  checkout with `safe.directory`, and the verifier rebuilt the commands without it. Both now
  build it with the same function.

### Security

- Web pages from other sites can no longer use the bridge. Host and Origin were checked only on
  the admin and pooling routes, so a page open in the user's browser could call tools through
  the bridge, including on HTTP servers the bridge adds credentials to. Every route now answers
  403 when the Host is a DNS name other than `localhost` (DNS rebinding), when the Origin is
  neither the bridge nor a `localhost` or loopback page, or when the browser marks the request
  as cross-site, except opening the dashboard from a link. MCP clients, the CLI and the
  dashboard work as before through `localhost` or an IP address; a client that reaches the
  bridge by another host name, such as `host.docker.internal`, now gets 403 and should use an
  IP address.
- The dashboard is built with Vite 7.3.7. Vite's development server has advisories up to 7.3.6
  (GHSA-9jrq-w75r-8gcw, GHSA-rq7h-c2jc-7f22, GHSA-698v-4r3x-3vcv, GHSA-r825-w8mm-5pxw,
  GHSA-587h-7wmj-h5pm). The published package ships the prebuilt dashboard and never runs that
  server; the built dashboard is unchanged.

### Changed

- The README again compares mcp-pacemaker with Supergateway, mcp-proxy, MCP Hub and ToolHive.
  Each cell was checked against the projects' October 2026 releases and is sourced in
  `docs/comparison.md`, which now ships in the package.
- The npm publishing tools accept 1.x release candidates. CI validation expects the 1.x Windows
  job names, and the runtime file check asks only for the pooling modules a 1.x package has. The
  1.x maintenance line now carries these same tools.

## [2.1.1] - 2026-10-15

Published to npm on 2026-10-17.

### Added

- `upgrade --fix-legacy-access` is a one-time step for a Windows 1.3 install that was set up from
  an administrator terminal. Run it from an administrator terminal. It gives the task's own
  run-as user full control of that 1.3 task and makes that user the owner of the 1.3
  `bin\cli.mjs`, and it records the previous permissions in
  `legacy-upgrade\access-<time>.json` first. Nothing else changes: the task XML, triggers,
  run-as account and run level, the other permission entries and the file contents stay the
  same and are checked afterwards. `--plan` shows the change without making it.
- The Windows release qualification can resume after a failed or killed run with
  `--resume RUN_DIRECTORY`. Each run records its inputs, controller, Docker engine, Windows
  build and passed steps in `run-state.json`. A resume refuses any change to those or to the
  kept evidence, sets the failed attempt aside next to the run and reruns only the steps that
  did not pass. The offline verifier checks the recorded history; the published regression
  statement is unchanged.

### Fixed

- Upgrading a Windows 1.3 install that was set up from an administrator terminal no longer fails
  part-way. Windows makes Administrators the owner of that task and lets your account only read
  it, and makes Administrators the owner of the files, so the upgrade, which must run as an
  ordinary user, was refused while copying the CLI file and would then have failed while holding
  the task. Planning now checks these permissions first and stops before any process capture,
  download or change. It names each item and the fix. Installs set up from a normal terminal
  are unaffected.
- `upgrade --to` from an elevated terminal is now refused before planning and before any
  confirmation prompt, with the normal-terminal next step. It used to ask for the restart
  confirmation first and refuse afterwards.
- Managed upgrades no longer fail behind npm mirrors that publish only SHA-1 checksums, such as
  some Azure Artifacts upstreams. Each release now carries the SHA-512 dependency lock it was
  released and tested with (`bin/dependency-lock.json`, declared by `dependencyLock` in
  `bin/upgrade-capability.json`), and staging installs exactly that lock with `npm ci` through
  your configured registry, including when `replace-registry-host` is `never`.
  Staged dependencies no longer move to newer in-range versions at upgrade time. Targets without
  the lock keep the old resolution, and an entry without SHA-512 integrity now names the package.
- The Windows legacy process broker now waits up to eight seconds instead of two for each WMI
  command-line query, and reports the first real failure instead of a generic
  `Argument query cancelled`. A WMI timeout is reported as `Argument query timed out`. On a busy
  host with about 1,000 processes the two-second limit made legacy planning fail.
- `reload` no longer reports a slow bridge as `bridge DOWN`. The bridge may spend its whole
  pooling budget settling a pending batch before it answers, but the CLI gave up after five
  seconds. It now waits past that budget and reports a late answer as a timeout. Status
  checks wait ten seconds instead of two before treating a bridge as down. A refused
  connection still fails at once.
- Upgrading a busy Windows 1.3 install no longer fails. The legacy process broker put every
  process under the 1.3 bridge into the plan and refused when that list changed, but a busy
  bridge starts and ends a session process every few seconds. It also refused any install
  with more than 512 such processes (one had 533), and the upgrade refused whenever 1.3
  rewrote `sessions.json`, which it does on every session start and end. The plan now holds
  only the supervisor and the bridge. The stop ends the supervisor, holds a handle to every
  process under the bridge, ends the bridge, and then stops everything it holds plus anything
  those processes started, up to 2048 processes. Holding them first matters: Node ends a
  process's direct children with it, and 1.3 runs each bare server command under `cmd.exe`,
  so ending the bridge first would have left those servers running with no traceable parent.
  A process it cannot stop is reported and left running instead of blocking the upgrade.
  Capture and revalidation also get 120 seconds from the request instead of 14 to 15 seconds
  from the broker's start, which a loaded host could use up before the capture began.
- A 1.3 upgrade started from inside the 1.3 tree, for example through an MCP server's shell,
  is now refused before anything changes. It would have stopped itself part-way.
- A managed upgrade no longer refuses because a client is connected. The bridge counted every
  open session as active work and refused after eight seconds, and once any client had dropped
  a stream it refused every later upgrade until it restarted. Each refusal also left the bridge
  answering 503 until `upgrade --recover`. Now calls in progress and config work get up to
  eight seconds to finish, and open sessions and calls still running end with the restart.
  Config work still unfinished then refuses the upgrade, and the upgrader resumes the current
  version, trying for up to ten seconds while that work settles. A session that starts or ends
  during the download no longer fails the upgrade either; only `servers.json` must be
  unchanged. The installed version runs an upgrade, so this applies to upgrades from 2.1.1 on.
  To upgrade from 2.1.0, close your MCP clients and restart Pacemaker first.
- `prewarm` no longer crashes on Windows with
  `Assertion failed: !(handle->flags & UV_HANDLE_CLOSING)` after the bridge refuses a change. It
  prints the refusal and exits with status 1. Node 23, 24 before 24.20.0, 25, and 26 before
  26.7.0 can abort a process that exits soon after `fetch`
  ([nodejs/node#56645](https://github.com/nodejs/node/issues/56645)), so `prewarm` now talks to
  the bridge with `node:http` like the rest of the CLI. A bridge that does not answer within ten
  seconds is now reported by port instead of as `The operation was aborted due to timeout`.

### Changed

- Upgrades now follow one written rule: an upgrade may end open sessions and calls in progress,
  and never retries a call; it never changes `servers.json` or your client setup. See
  [upgrades and rollback](docs/upgrades.md#what-an-upgrade-keeps-and-what-it-ends).
- The Windows 1.3 upgrade accepts `--yes` to confirm the plan shown, like other upgrades, and
  its confirmation now says what ends and what is kept. It used to require an interactive
  terminal and ask you to pause callers first. Explicit-account (`--user`) upgrades still need
  interactive confirmation, because they also create a task for that account.
- Split the Windows release qualification into a contained lane and a host session lane.
  The qualification container has no interactive logon, so it now verifies the
  `source-ordinary` contract and defers the four session-bound test files; those files run
  on the publishing host under an ordinary, non-elevated interactive account and produce a
  `session-lane.json` receipt that the offline verifier requires, bound to the same commit.
  This closes a gap where those four files ran in no automated lane.

## [2.1.0] - 2026-10-12

Published to npm on 2026-10-14.

### Added

- Explicit managed `upgrade --to`, read-only plans, isolated `--sxs` instances with
  retained OS-assigned listeners, stable launchers, admission control and a durable
  activation/recovery journal. Bare `upgrade` and `--self` remain compatible.
- Preserve ports and host wiring during managed replacement; retain the previous
  package and restrict rollback to verified, unchanged pre-admission state.
- Add one-time restart-only migration for the exact Windows 1.3.0 registration,
  with interactive uncertainty acknowledgement, held process identities, partial
  observed-descendant receipts and scoped task/CLI rollback. No machine reboot.
- Refuse unsupported or unknown supervisor/autostart identities before interruption.
- Add explicit Windows original-account upgrades with a task-only administrator
  controller and authenticated original-user worker. Keep current-user scope as
  the default, preserve task security/account settings, and refuse unavailable or
  changed logged-on session identity. Real elevated two-account qualification
  remains required; `--all-users` is unsupported.

### Fixed

- Contain Windows bridge descendants in a kill-on-close Job Object before any
  workload starts, preventing nested cmd/Node trees from surviving abrupt bridge
  loss. Fail startup if containment cannot be established.
- Preserve existing task security during legacy migration instead of resubmitting
  its owner, allowing an ordinary user to update an eligible Administrators-owned
  task without changing its permissions.
- Handle Task Scheduler's equivalent XML serialization during post-write checks
  and restoration, including rediscovery after rollback. Keep raw revision
  preconditions, original backups and complete resource-security checks intact.
- Avoid Windows upgrade-authorization failures caused by slow thread enumeration
  and already-terminated thread records while retaining complete identity and
  authority checks.
- Capture larger legacy process trees with bounded discovery and distinguish
  reused parent PIDs from proven descendant relationships.
- Recheck shared-session test cooldown deadlines after early timer delivery before
  acquiring a replacement generation.
- Wait for the metrics test process and its stdio to close before removing fixture files.
- Pin the Windows process-lifetime and task-channel helpers to their own packaged directory
  instead of inheriting the caller's working directory. A process's working directory cannot
  be removed on Windows, so a detached helper previously blocked removal of the instance,
  configuration and staging directories with `EPERM`.
- Report the native refusal reason when the task channel declines a request, instead of a
  bare refusal with no cause.

### Security

- Refuse elevated or unverified default Windows upgrade and recovery before
  staging, task writes or runtime launch, preserving the original runtime authority.
- Raise the CLI's `smol-toml` floor to `1.9.0`.
- Move the dashboard build to Tailwind CSS `4.3.3`, removing the vulnerable
  `braces` and `postcss-selector-parser` dependency paths, and pin `source-map-js`
  to `1.2.2`.
- Retire the 2.0.2 producer exception from fresh native and OSV scans. New releases
  require complete clean producer evidence; historical receipts retain their
  original source bindings and expiry.

### Changed

- **Breaking for privileged callers.** The bridge, supervisor and default upgrades now verify
  the caller before any runtime work and refuse an elevated or root caller at startup with
  `User-runtime execution refused: …`. This is not Windows-only and not upgrade-only: on Linux
  and macOS a `root` process is refused, which includes the default user in most container
  images. There is no override; run as an ordinary account. Shipping this in a minor release is
  deliberate — the previous behaviour let a bridge run with authority it could not verify.
- Update the Tailwind PostCSS adapter, class-merging dependency, generated dashboard
  assets and license attribution while retaining the existing theme configuration.

## [2.0.2] - 2026-10-06

### Fixed

- Replace the old GitHub-install quick start in the npm package documentation with
  npm-first installation, exact-version commands, prerequisites and setup boundaries.
- Preserve npm package-type permissions in isolated consumer checks instead of silently
  reverting directory, file, Git, or remote dependency restrictions to npm defaults.
- Resolve native directory watcher paths in publication and compatibility test helpers,
  avoiding Windows short-path watcher crashes without changing the selected files.
- Restore the legacy publisher's skipped-matrix job and whole-second timestamp handling
  in reusable secret-collection admission, preserving source and execution checks.

### Changed

- Make the manual npm publisher reusable for explicitly selected stable 1.x/2.x
  versions, with immutable published comparison peers and no active bootstrap actions.
- Keep the existing GitHub source-CI, collection/review, preparation, OIDC staging,
  verification and separately approved owner-publication route for the selected release.

### Security

- Record a temporary **2.0.2-only producer risk acceptance** for `smol-toml 1.8.0`
  in the CLI runtime and `braces 3.0.3`, `postcss-selector-parser 6.1.4` and
  `source-map-js 1.2.1` in UI build tooling. The October 6 review keeps the
  original **2026-10-12T00:00:00Z** expiry and binds both unchanged producer
  locks and the exact native reports. Raw audit/OSV findings remain visible.
  Dependency upgrades stay deferred from this documentation release.
  This is not a patch or a clean advisory result; fresh-consumer findings are
  not exempted. Remediation and exception removal are required
  before expiry or the next release. See the
  [exact advisories, exposure, mitigations and follow-up](docs/npm-publishing.md#temporary-202-producer-risk-acceptance).

## [2.0.1]

### Changed

- Prepare 2.0.1 for a separate npm publication, with exact-version guidance from the current
  major's maintained channel. Channel rollback and backend adoption are not automatic upgrades.
- Document durable service replacement, explicit legacy maintenance, platform prerequisites,
  and the difference between npm provenance and Windows executable signing.

### Added

- Source-bound, manual npm preparation/staging tooling, bundled third-party notices, and
  fresh-consumer package checks.
- Explicit patch compatibility pairs alongside the unchanged 1.3.0/2.0.0 historical pair;
  maintenance-branch CI and Node 24 coverage.

## [2.0.0] - 2026-09-12

### Breaking

- Version 2.0 changes the pooling save contract from immediate application to queued batches.
  API clients must send `x-mcp-pooling-batch: 1` and distinguish HTTP 202 acceptance from
  activation. Older clients are rejected without staging a change.
- The `prewarm` CLI returns after staging, not after activation. Scripts must observe the batch
  result before relying on the new settings. Undo restores the whole batch, not one server.
- Update the CLI and reload open dashboard pages when upgrading the bridge from 1.3.0.
  Before downgrading, use 2.0 to resolve any pending or interrupted configuration transaction.

### Changed

- Pooling changes stage a complete configuration copy and reload five seconds after the last
  accepted change. The UI and CLI distinguish Pending, Applying and completed activation;
  Reload now flushes a batch, and Cancel/Undo explicitly applies to the whole batch.
- Batch-capable clients identify the asynchronous save protocol. Older clients are rejected
  before staging instead of reporting an accepted change as already enabled.
- Windows configuration saves use directory-inherited auditing without requiring audit-read
  privilege. A non-blocking notice explains that custom per-file audit rules may not carry
  forward; ordinary access and supported integrity protections remain required.
- Windows saves retain an existing owner that matches the caller user or token default owner,
  preserving supported legacy writes after downgrade. Other owners still use checked transfer,
  and source write access remains required.

### Added

- Permanent real-version compatibility gates for **1.3.0 and 2.0.0 only**, using pinned
  published 1.3.0 code and an actual packed 2.0.0 candidate. CI covers CLI/API pairs on
  Windows/Linux/macOS with Node 20/22 and built dashboard pairs in the Linux Chromium job:
  immediate legacy saves/Undo, fresh-nonce protocol refusal, actual old-tab restart/refresh,
  queued save/Cancel/Undo, settled upgrade/downgrade configuration bytes, and same-authority
  legacy write/Undo capability after downgrade (or the unchanged known Windows audit refusal).

### Fixed

- Preserve recovery checkpoints after uncertain post-placement failures without replaying
  writes or accepting corrupt journals.
- Avoid dispatching process-tree termination for children already known to have exited,
  including failed session resumes.

### Security

- Raise the `smol-toml` minimum and locked version from 1.7.0 to 1.8.0 to address
  [CVE-2026-85730](https://github.com/squirrelchat/smol-toml/security/advisories/GHSA-7w5x-hrqm-74c2).
  Malformed TOML ending with a comment in an unclosed array or inline table now produces a
  parse error instead of hanging the CLI while reading Codex configuration.

## [1.3.0] - 2026-09-08

### Added

- Cumulative per-server process launch, failed launch, warm adoption, new session and resume
  counters. The status snapshot identifies the bridge instance and interval start so process
  churn can be compared without mixing time windows. Latency samples remain capped separately.
- One-click pre-warming controls and conflict-safe Undo, with the requested warm count and
  resident-process cost shown before activation. Pooling policy edits preserve active children.
- A consolidated pre-warming dashboard tab and `mcp-pacemaker prewarm` CLI view, both using
  the same snapshot data. Explicit CLI actions enable, disable or undo one server's settings.
- `mcp-pacemaker logs` reads the durable log and retained rotation with `--follow`, `--since`,
  `--server` and literal `--grep`. Multiline context, partial UTF-8 writes and rotation are
  handled without treating continuation lines as independent server records.
- Opt-in shared stdio children for compatible stateless tools sessions. One real initialization
  serves virtual sessions with owner-scoped IDs, progress, cancellation and cursors, bounded
  queues, idle retention and draining. Unsupported features fail explicitly; uncertain tool
  calls are never replayed. UI and CLI distinguish shared children from uninitialized pools.

### Fixed

- Reserve session capacity before asynchronous startup, preventing queued cold starts from
  overbooking the configured cap. Concurrent resumes of one session share one handshake.
- Bind session lookup and deletion to the requested server. A stale exit or deleted resume
  cannot remove or resurrect a replacement session.
- Distinguish bridge-generated transport errors from identical numeric codes returned by an
  upstream, so a legitimate server response is not mislabeled as a bridge timeout.
- Guard shared JSON before serialization in both directions, including on Node 20, and bound
  combined response sizes. Excessive depth or output produces controlled errors rather than
  crashing the bridge or silently replaying tool calls.
- Identify changed metadata fields when a pooling write is refused by the conflict guard.
- Avoid false Windows pooling conflicts from unrelated timestamp updates while retaining
  audit, integrity-label, permission and file-identity checks. Refuse automatic writes when
  audit policy cannot be verified or preserved.
- Run configuration writes in a bounded, serialized worker so Windows permission inspection
  does not block the bridge's request processing.
- Replace per-write PowerShell startup and C# compilation with a bundled, reproducibly built
  Windows security helper while retaining the same permission-preservation checks.
- Bound configuration-write queueing and execution with shared cancellation. Report uncertain
  or late-committed replacements honestly and reload saved state after a worker exits, even
  with config watching disabled. Never replay a timed-out operation.
- Update the UI build's `browserslist` dependency to 4.28.9 to address its published memory-growth
  and custom-stats advisories.

## [1.2.0] - 2026-09-04

### Added

- **Cold start is measured.** The bridge spawns every child, so it is the only thing positioned
  to know what starting a server actually costs — and it was throwing that away. `/api/status`
  and the dashboard now report p50/p95/max spawn time per server, timed from `spawn()` to the
  server answering `initialize`, because a process existing says nothing about the package
  manager work that follows it. On the author's machine one server measured a 20s cold start
  while the pre-warm pool sat empty and a server that starts in 200ms had a full one.

- **A gate on concurrent cold starts** (`MCP_MAX_CONCURRENT_SPAWNS`, default 2). Servers launched
  through `npx`, `uvx` or `dnx` share one package cache, and starting several at once can corrupt
  it: 17 simultaneous `npx` invocations here produced `npm error code ECOMPROMISED / Lock
  compromised` and failed every one of those sessions. No server definition can fix that — it is
  a property of the concurrency — so the bridge queues cold starts instead. The slot is held
  until the child first speaks, which is when the expensive part is over.

  Only servers that actually use a package manager are gated; a plain `node server.js` shares no
  cache and was never at risk. Detection is from the command, and per-server
  `sharedPackageCache` forces it either way for a wrapper script the heuristic cannot see.
  Waiting for a slot is bounded by `MCP_SPAWN_GATE_WAIT_MS` (15s) — past that the spawn proceeds
  ungated, because a corrupted cache is a risk while a hung client request is a certainty.

- **Pooling advice, never pooling by default.** When a server's measured cold start passes
  `MCP_POOL_ADVICE_MS` (2s), `doctor` and the dashboard name the number and print the exact
  config that would hide it, sized from observed peak concurrency. It is not applied: a warm pool
  costs a resident process per slot, and that is the user's call to make. Cold start is otherwise
  invisible to the person paying for it, who just experiences a slow tool.

- **Pools size themselves once you opt in.** `sharing: "pool"` with no `minWarm` now targets peak
  concurrent sessions over the last hour, capped by `MCP_WARM_MAX` (8). An explicit `minWarm`
  still wins. Defaulting to one warm child is how a burst of 17 sessions ended up paying 16 cold
  starts on a server that was configured to pool.

- **Restart reporting.** `/api/status` carries how long ago the bridge restarted and how many
  clients held a session before it and have not come back; `status` warns and the dashboard shows
  a banner. The bridge re-establishes those sessions correctly, but some clients treat a single
  connection failure as permanent and need an MCP reload — this says who.

- `cappedSessions` alongside `sessions`, so a server's count matches the cap actually enforced.
  The cap counts Streamable HTTP sessions while the display summed those and classic SSE, which
  is how a server showed `33/32`.

### Changed

- **A 401 or 403 only counts against health when the bridge holds the credential.** For a server
  with `auth: {type: none}` the *client* authenticates, so an opening 401 is the handshake
  working as designed. Counting it flipped a healthy server to `failing` every 60 seconds. The
  rule is now the one that matters: failing means the tool actually failed.

- **The bridge's own 503 counts as a failure.** Refusing a session at the concurrency cap is the
  most client-visible failure the bridge produces, and it was invisible to health — an operator
  saw a healthy server while the bridge was the thing saying no.

- A terminated session still answers **404**, per the transport spec, which makes re-initializing
  on 404 a client MUST. An earlier revision of this work returned 410 for sessions known to be
  gone; it reads better to a human and strands a compliant client, since 410 has no defined
  recovery behaviour. The distinction moved to the response body and the log, where a client is
  not allowed to care about it.

### Fixed

- **A warm pool never refilled after a child died on its own.** The exit handler removed the
  corpse and stopped; refill only ran on boot, on take, on recycle and on reload. A pooled server
  that went quiet drained to empty and stayed there, silently degrading to a cold spawn per
  session — the exact failure pooling exists to prevent, and invisible because an empty pool
  looks like one nobody has asked for anything yet. Seen here as one server sitting at `warm: 0`
  for three hours while another with identical config stayed full purely because it was busy.
  Refill now happens on an unattended exit, with backoff so a child that dies instantly cannot
  become a spawn loop.

- **A pooled server counted every failure twice.** A warm child adopted into a session kept the
  pool's exit handler and gained the session's, and both reported the exit — so an identical
  server lost health twice as fast for having been pooled.

- **A pool refilled one child per take,** so a burst that emptied it recovered long after the
  burst was over. Refill now runs toward the target in one pass, bounded by the spawn gate.

- A static `authorization` header did not mark a server as bridge-authenticated, so its 401 read
  as `unknown` forever and its challenge was relayed to a client that could not act on it.

- The health probe no longer calls servers the bridge does not authenticate.

- SSE streams are closed on shutdown instead of dropped. A clean close reads as "reconnect" to a
  client; a dropped TCP connection reads as a transport fault, and some clients latch on that.

- A failed request names the credential source it actually used — `audience X`, `auth.command`,
  or the configured `authorization` header — rather than a generic message.

- `staleClients` counts only clients that were active near the restart. It counted every resume
  record predating the restart, and the resume file holds a day of churn — one polling client
  left hundreds of dead ids, so a restart reported 326 stale clients where there were three.

## [1.1.0] - 2026-09-03

### Added

- **Edit `servers.json` without restarting.** Save the file and the bridge picks it up, or run
  `mcp-pacemaker reload` (also `POST /admin/reload`). The reload is a diff: servers whose
  definition is unchanged keep their processes and their live sessions, so adding one server no
  longer costs an outage on every other one. A file that does not parse, or a server with neither
  `command` nor `url`, is rejected whole — the bridge logs why and keeps serving the last good
  config, so a half-written editor save cannot take anything down. `MCP_CONFIG_WATCH=0` requires
  an explicit reload instead of watching the file.

- **Per-server health.** `/api/status`, `doctor`, `top` and the dashboard now report each server
  as `ok`, `failing` (with a count of consecutive failures), or `unknown`. Previously the only
  signal was `lastError`, which is sticky and only ever accumulates: a server that failed once
  last week looked exactly like one failing right now, and one that had recovered still showed
  the old error. A server here returned 401 on every call for hours while the dashboard showed
  nothing wrong. `unknown` is deliberately distinct from `ok` — a server nobody has called is not
  claimed to be working.

  Health is derived from traffic already being proxied, so it costs nothing. A JSON-RPC error
  *from* a server counts as healthy, because the server answered; a 401/403, a 5xx, a spawn
  failure or a non-zero exit counts as failing.

- **Optional health probing.** `MCP_HEALTH_INTERVAL_MS` (or per-server `healthIntervalMinutes`)
  periodically calls an HTTP server so an idle one gets a verdict before a client needs it —
  a credential that expires overnight is otherwise found by a failed tool call. Off by default,
  since a probe is a real request to somebody else's service. stdio servers are not probed: that
  would mean spawning a process, which costs more than the request it would pre-empt.

- **A durable log.** The bridge writes `bridge.log` alongside its config and rolls it at
  `MCP_LOG_MAX_BYTES` (default 5 MB, keeping one previous file). Set it to `0` to disable.
  Previously the only history was an in-memory buffer served by `/api/logs`, which holds a few
  hundred lines: a client that reconnects every 30 seconds fills that in about two minutes, so
  nothing that happened overnight could be explained the next morning. Redirecting stderr was
  not an alternative, because the supervisor starts the bridge without a redirect. See
  [SECURITY.md](SECURITY.md) for what the file does and does not contain.

### Fixed

Everything since 1.0.0, including two defects that combined to send a client to the browser to
sign in repeatedly, for a server it was never responsible for authenticating.

- **A credential is cached for no longer than it is actually valid.** The configured
  `refreshMinutes` was applied as a flat window, but an auth command usually returns a JWT served
  from the provider's own cache — `az account get-access-token`, for instance, hands back a token
  it minted earlier, which can already be most of the way through its life. The bridge then went
  on presenting a dead token for the rest of the window while reporting it as healthy, and every
  request to that server returned 401. A JWT's `exp` claim now bounds the cache entry, a token
  that arrives already expired is not cached at all, and an opaque (non-JWT) credential still
  falls back to `refreshMinutes`.

- **An upstream 401 is no longer turned into a login prompt for a server the bridge
  authenticates.** The challenge was relayed for every proxied server, so when the bridge's own
  credential was refused, the client was told to authenticate — a login it cannot win, because
  the bridge overwrites whatever token the client returns with its own on the next request. The
  effect was a client sent back to the browser to sign in over and over, for a server it was
  never responsible for authenticating. A 401 on a server with `audience` or `auth.command` is
  now reported as the bridge-side failure it is (`lastError`, plus a log line), the rejected
  credential is discarded rather than served for the rest of its window, and no challenge is
  passed on. Servers with `auth: none`, where the client really is the one authenticating, are
  unchanged.

- **A bare `audience` is expanded into its token command in exactly one place.** The expansion
  was duplicated, and the expanded string doubles as the token cache key, so the two copies
  drifting apart would have minted under one key and looked it up under another — silently
  disabling the cache.

- **The session retention window is now enforced while the bridge runs**, not only when
  `sessions.json` is read at startup. A bridge left running for days kept accepting session ids
  well past `MCP_RESUME_TTL_MS` and kept rewriting them to disk, so the file grew without bound
  — on a bridge up for 28 hours, records 45 hours old were still being honoured under a 24-hour
  window. Expired records are now refused at resume time and dropped as the file is written.

- **A server named after one of the bridge's own routes is now reported.** `api`, `admin`, `ui`,
  `status` and `.well-known` are answered by the bridge before it consults the server table, so a
  server with one of those names was unreachable and nothing said so — the client simply got the
  bridge's own reply. `doctor` and the dashboard Health page now flag it.

- **A crash keeps its own error message.** When a server exited and the in-flight request then
  timed out, the generic timeout overwrote the exit code and stderr tail that explained why —
  replacing the cause with the symptom. A timeout is now only recorded while the child is still
  alive.

- **A scheduled recycle added by a config edit now takes effect.** The recycle interval was
  computed once at startup from the servers that had `recycleMinutes` then, so a server given one
  later would never be recycled. The schedule is rebuilt on every reload.

### Internal

Changes that affect contributors rather than users.

- **The test suite leaked 24 processes per run.** Tests tore the bridge down with `child.kill()`,
  which on Windows is `TerminateProcess` — the bridge's `SIGTERM` handler never ran, so every
  server child it had spawned was orphaned. Running the suite a few times inside the fixture's
  120s self-destruct window loaded the machine enough that teardown elsewhere missed its
  deadline, which surfaced as an intermittent failure in the kill-tree test that looked unrelated.
  Tests now tear down the whole process tree via `test/helpers/kill-bridge.mjs`; the leak is zero
  and the suite passes 8 consecutive runs.

- **The suite checks itself.** `npm test` names its files explicitly, which is portable across
  the Node versions in CI but drifts silently — two new test files were written, passed when run
  directly, and did not run under `npm test` at all. `test/suite-integrity.test.mjs` now fails if
  a test file is missing from the list, if the list names a file that no longer exists, or if two
  files claim the same port.

- The `stubborn-mcp-server` test fixture deliberately outlives its stdin closing, and its
  self-destruct timer was scoped to the `--heartbeat` flag. Fixtures spawned without that flag
  therefore survived the run and accumulated across runs. The timer is now unconditional.
- The test port allocation, recorded at the top of `test/auth-token.test.mjs`, had drifted from
  the assignments actually in use. It has been rebuilt from real usage and now lists every file.
  A duplicated port fails only under the parallel suite and only intermittently, so the note is
  worth keeping accurate.

## [1.0.0] - 2026-08-30

First public release. It starts at 1.0.0 rather than 0.x because the bridge, its config format
and its HTTP surface have been running a real 15-server setup daily rather than only a test
suite, and the items below are the defects that shook out of that. Treating the config schema and
the `/<name>/mcp` endpoints as a stable contract from the first tag is honest about that, and
means later changes to them have to be versioned properly.

### Added

- **Bridge** (`mcp-bridge`): a zero-dependency local HTTP endpoint that keeps MCP servers
  running independently of any editor or CLI. stdio servers are exposed over both SSE
  (`/<name>/sse`) and Streamable HTTP (`/<name>/mcp`); remote servers are reverse-proxied at
  `/<name>` with credentials injected.
- **Setup CLI** (`mcp-pacemaker`): `init` detects installed MCP hosts, imports their servers,
  wires them to the bridge, registers auto-start and starts it. `import`, `plan`, `install`,
  `emit`, `upgrade`, `status`, `doctor`, `start`, `stop` and `uninstall` cover the rest of the
  lifecycle. Every config write is backed up first, and `plan` is a dry run.
- **Host adapters**: VS Code, Cursor, Claude Desktop, Copilot CLI, Gemini CLI, Codex CLI and
  Claude Code, each written in that host's own config format and location.
- **Pluggable auth**: `command` (e.g. `az account get-access-token`), `env`, `static` and
  `none`, with a per-key token cache and configurable refresh window.
- **Auto-start and supervision**: a per-user scheduled task on Windows (logon plus workstation
  unlock, no admin required) and a supervisor that restarts the bridge if it exits. A bridge
  started against a port another pacemaker already serves adopts it and exits cleanly instead
  of thrashing.
- **Dashboards**: a web UI at `/ui` and a live terminal UI via `mcp-pacemaker top`, both
  showing sessions, warm pool, token expiry and recent events. The web dashboard streams over
  SSE and can recycle a server; its `Health` tab runs the same checks as `doctor`.
- **HTTP API**: everything the dashboards show is plain JSON on the same loopback port —
  `/status`, `/api/status`, `/api/doctor`, and the `/api/events` + `/api/logs` SSE streams.
  `POST /admin/recycle/<name>` restarts a server and is guarded by loopback plus a per-start
  nonce written next to the config.
- **Session controls**: warm pooling, `maxSessions` caps, idle reaping and per-server recycle.
  Idle reaping frees the server process without ending the client's session — a client that comes
  back is served transparently against a freshly started server.
- **Resumable sessions**: a client's session id survives the bridge restarting, a recycle, or an
  idle reap. The bridge records the client's `initialize` and replays it against a fresh server
  process, so the client keeps using the id it already holds. Disable with `MCP_RESUME=0`; the
  retention window is `MCP_RESUME_TTL_MS` (default 24h). An explicit `DELETE` is final.
- **Scheduled recycle**: per-server `recycleMinutes` (or `MCP_RECYCLE_MINUTES`) restarts servers
  that hold a credential they can only refresh interactively. Because a recycle is now invisible
  to connected clients, the bridge does this itself rather than needing an editor extension.
- **Timeouts**: `MCP_REQUEST_TIMEOUT_MS` (default 30s) for ordinary calls, and a separate
  `MCP_INIT_TIMEOUT_MS` (default 180s) for `initialize`, which also pays for spawning the server.
- **Proactive credential refresh**: a cached token is renewed shortly before it expires
  (`MCP_TOKEN_REFRESH_LEAD_MS`, default 5 minutes) instead of the expiry being discovered by a
  request. Only credentials already in use are refreshed.
- **OAuth pass-through for proxied servers**: the bridge answers
  `/.well-known/oauth-protected-resource/<name>` from the upstream, so a client authenticating
  against the bridge can discover where to log in. The `resource` field is rewritten to the
  bridge's own URL for that server, because RFC 9728 has the client check it against the URL it
  is addressing and reject a document that names anything else; a 401 challenge is rewritten the
  same way so it points at the bridge's copy. `authorization_servers` and `scopes_supported` are
  relayed untouched, and those are what determine the audience, so the token stays valid for the
  upstream behind the bridge.
- **Queue at the concurrency cap**: at `maxSessions`, a new session waits briefly
  (`MCP_QUEUE_TIMEOUT_MS`, default 10s) for a slot before being refused, so a burst is absorbed
  rather than failed outright.

### Hardening

There is nothing to fix relative to a previous release, but the following were found and fixed
by running this against a live 15-server setup before publishing. They are recorded because each
one is a trap for anyone building something similar.

- Tear down the whole process tree on Windows. Bare commands (`npx`, `uvx`, and `.cmd` shims)
  spawn under a `cmd.exe` wrapper, so `child.kill()` signalled only the wrapper and left the
  real server orphaned on every recycle, idle reap, session close and shutdown. The orphans
  also held their tokens, so a recycle could leave two servers competing.
- Hold keep-alive sockets open past Node's 5 second default. A client busy across that window
  never processes the server's `FIN`, so the socket stayed pooled and the next request failed
  with `ECONNRESET`.
- Never cache an empty auth-command result. A token tool can exit 0 while printing nothing;
  caching that served an empty credential for the full refresh window, so every upstream
  request returned 401 until it expired.
- Mint one token per key. On startup every server requested its token at once and each spawned
  its own token process, which is what made those concurrent calls return nothing.
- Run auth commands through a shell so quoted arguments survive. Constructing `cmd /c <command>`
  by hand re-escaped embedded quotes and broke any command quoting a path with spaces.
- Wire VS Code over Streamable HTTP instead of SSE, the transport behind `-32001` reconnect
  failures.
- Rewrite an existing entry in place when a host already lists a bridged server under a
  different key, instead of adding a duplicate registration of the same server.
- Report warnings in the `doctor` summary rather than printing `all good.` beneath them.
- Resolve a server's relative command and arguments against a working directory it carries in
  its own config, instead of depending on how the bridge was launched. A server defined as
  `node .vscode/mcp/<name>/index.js` failed with `MODULE_NOT_FOUND` whenever the bridge started
  without the matching `--cwd`.
- Report a server that starts and then exits non-zero, including the tail of its stderr.
  `lastError` was only set when the process failed to spawn, so a server crashing on startup
  left `/api/status` and `doctor` looking healthy while every session died.
- Give `initialize` its own timeout. Sharing the 30s call timeout meant a server whose first run
  downloads itself returned `-32001 upstream timeout` and appeared broken.
- Reap idle sessions by default (`MCP_IDLE_TIMEOUT_MS`, 30 minutes). Clients are not obliged to
  send `DELETE` and some never do; one observed client opened a session per run and left 241
  server processes running within an hour. Reaping is safe because a returning client's session
  is transparently re-established.
- Do not let a killed child's late `exit` event delete the session that replaced it. `taskkill /F
  /T` takes about a second on Windows, so a client returning inside that window was resumed onto
  a fresh server and then silently dropped when the old exit finally arrived — the failure that
  session resume exists to prevent. The mapping is now torn down only if it still points at the
  child that exited.
- Do not reap a session that has a request in flight, and measure the idle clock from when a
  request finished rather than when it started. A call slower than the idle timeout previously
  had its server killed underneath it, leaving the caller waiting for a reply that could never
  arrive.
- Report a server whose relative script path cannot resolve. `doctor` and the dashboard health
  page now flag a stdio server whose arguments name a path that does not exist from the directory
  it would run in, and warn when a relative path is used with no `cwd` at all. This failure was
  otherwise silent: the server was listed as configured and only died when a client first called
  it. Package specs passed to a runner (`npx @scope/pkg`) are not mistaken for paths.
- Strip hop-by-hop headers from proxied responses (RFC 9110 §7.6.1). A header the upstream named
  in its own `Connection` header, or a `trailer` it announced, is connection-scoped and was being
  relayed to the client, where it is meaningless or misleading.
- Do not report a teardown the bridge initiated as a crash. `taskkill /F` exits non-zero, so
  every recycle, idle reap and session close was recorded as a failure, burying real ones.

[Unreleased]: https://github.com/girishkvs/mcp-pacemaker/compare/v2.1.3...HEAD
[2.1.3]: https://github.com/girishkvs/mcp-pacemaker/releases/tag/v2.1.3
[2.1.2]: https://github.com/girishkvs/mcp-pacemaker/releases/tag/v2.1.2
[2.1.1]: https://github.com/girishkvs/mcp-pacemaker/releases/tag/v2.1.1
[2.1.0]: https://github.com/girishkvs/mcp-pacemaker/releases/tag/v2.1.0
[2.0.2]: https://github.com/girishkvs/mcp-pacemaker/releases/tag/v2.0.2
[2.0.1]: https://github.com/girishkvs/mcp-pacemaker/releases/tag/v2.0.1
[2.0.0]: https://github.com/girishkvs/mcp-pacemaker/releases/tag/v2.0.0
[1.3.0]: https://github.com/girishkvs/mcp-pacemaker/releases/tag/v1.3.0
[1.2.0]: https://github.com/girishkvs/mcp-pacemaker/releases/tag/v1.2.0
[1.1.0]: https://github.com/girishkvs/mcp-pacemaker/releases/tag/v1.1.0
[1.0.0]: https://github.com/girishkvs/mcp-pacemaker/releases/tag/v1.0.0
