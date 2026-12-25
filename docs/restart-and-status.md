# Restart and status when the bridge is down

Design for roadmap item [B26](roadmap.md#b26--status-and-restart-when-the-bridge-is-down). It is
planned, not built.

## Problem

On Windows the bridge runs as a chain of processes that a per-user scheduled task starts:

    McpPacemaker-<port> task          at logon and on unlock
      wscript.exe launcher.vbs        exits as soon as node starts
        node stable-launcher.mjs      checks the package, then starts the supervisor
          node supervise.mjs          restarts the bridge if the bridge exits
            node bridge-child.mjs     the bridge

Every process that can start the bridge again is a node process. On 2026-11-26,
`taskkill /f /t /im node.exe` ended all of them at about 16:38, and the bridge stayed down until
the task was run by hand at 17:55. Four things went wrong:

1. **Nothing restarted it.** The supervisor ended with the bridge, and the task runs only at
   logon and on unlock. `wscript.exe` exits at once, so Task Scheduler never sees node end and
   its restart-on-failure setting never applies.
2. **Nothing told the user.** The dashboard is served by the bridge, MCP clients only see failed
   connections, and `mcp-pacemaker status` prints `bridge DOWN on :<port>` with no time or reason.
3. **Getting it back needed the internals.** What worked was running the task by hand, and no
   document says to do that.
4. **The start was slow.** The launcher took 2 min 21 s before it started the supervisor,
   because it first reads and hashes all 4,875 package files. A start loads 19 of them; 4,757
   are `node_modules` that only the CLI and the terminal dashboard use.

Two more facts shape the design. Upgrades only point `active.json` at the new version, so the
task and the launcher keep whatever they were set up with. And the task runs `launcher.vbs`
through Windows Script Host, while Windows plans to turn VBScript off by default around 2027.

## Goals

- When the bridge ends without a stop, it serves again within about 10 seconds, with nobody
  doing anything, while the user is signed in.
- A stop stays a stop: nothing undoes `mcp-pacemaker stop` or an unfinished upgrade.
- Someone who knows nothing about Pacemaker can see that it is down, why, and get it back in
  one step, from the Start menu, a notification or the CLI.
- No administrator rights, no new network port and no extra node process.
- Existing installs get all of this by upgrading.

## Not in scope

- **Keeping clients connected across a restart.** That is
  [B14](roadmap.md#b14--zero-downtime-restart-via-socket-handoff). Clients that do not
  reconnect still need an MCP reload.
- **A Windows service.** Installing one needs administrator rights, and to run as the user it
  would need the user's password.
- **Restarting a bridge whose supervisor still runs.** It may be ending its sessions (B22), or
  the supervisor may be restarting it again and again. This design only reports it.

## Design

    McpPacemaker-<port> task          at logon, on unlock and every 5 minutes
      mcp-pacemaker-keeper.exe        new: keeps running; not a node process
        node stable-launcher.mjs      changed: one per instance and a quick check
          node supervise.mjs          changed: moves old installs over
            node bridge-child.mjs     unchanged

### The keeper

A small native Windows program, built and checked like the four native helpers that the
package already ships, such as `ProcessLifetimeHelper.exe`. It has no window and no console,
Task Manager lists it as mcp-pacemaker, and a lock keeps it to one per instance.

The keeper waits on the supervisor process that `service-<port>.json` names (`pid` and
`execPath`). It first checks that the process really is that supervisor, for example that it
serves the control pipe the record names, because the record stays behind after a kill and
Windows reuses process IDs. When the supervisor ends, the keeper wakes at once and checks, in
this order, what happened:

| It finds | It shows | It does |
|---|---|---|
| An unfinished upgrade | Upgrading, or held for recovery | Waits; when held, shows the recovery command |
| The stop record that `mcp-pacemaker stop` writes | Stopped by you | Nothing until a start |
| A launcher that is still starting | Starting | Waits; after 3 minutes, shows it as stuck |
| Another program on the port | Port in use, and by what | Does not start; checks again every 5 minutes |
| None of these | Ended without a stop | Starts the launcher again |

A bridge that `mcp-pacemaker start` or an upgrade starts is not the keeper's child, so the
keeper also watches `service-<port>.json` and waits on each new supervisor it names. It also
watches the stop record and the upgrade journal, so a stuck stop or upgrade is shown even while
its supervisor still runs.

To start, the keeper runs `node stable-launcher.mjs` hidden, as the task does today. If a start
fails, it waits 2 s, 5 s, 15 s, 60 s and then 5 minutes between tries. After 5 failed tries in 15
minutes it shows the bridge as failed and sends one notification, then keeps trying every 5
minutes, or at once when the user starts it. The task's triggers do not reach a running keeper.

When the keeper itself starts, at logon, on unlock or on a repeat, it uses the same table without
a notification: it waits on a supervisor that is already running, or starts the launcher. It
does nothing while the session is ending.

The keeper's states. In Checking it takes the first that applies: an unfinished upgrade, the
stop record, a running supervisor, a start under way, another program on the port, or none of
these.

```mermaid
stateDiagram-v2
    direction LR
    state "Upgrading or held" as Upgrading
    state "Stopped by you" as Stopped
    state "Port in use" as PortInUse
    [*] --> Checking
    Checking --> Running: supervisor up
    Checking --> Upgrading: unfinished upgrade
    Checking --> Stopped: stop record
    Checking --> PortInUse: port taken
    Checking --> Starting: start under way, or none of these
    Running --> Checking: supervisor ends, or a stop or upgrade begins
    Starting --> Running: bridge answers
    Starting --> Stuck: no answer in 3 min
    Stuck --> Running: bridge answers
    Stuck --> Retrying: start failed
    Starting --> Retrying: start failed
    Retrying --> Starting: after the next delay, or a user start
    Retrying --> Failed: 5 failures in 15 min
    Failed --> Starting: every 5 min, or a user start
    Stopped --> Checking: a start clears the record
    Upgrading --> Checking: upgrade or recovery ends
    PortInUse --> Checking: every 5 min, or Try again
```

The keeper writes its state to `keeper-<port>.json` next to `servers.json` (state, since when,
reason, tries, and how the last supervisor ended), and each decision to `keeper.log`, rolled
like `bridge.log`. The CLI, the Start menu entry and the notifications all read that state.

The keeper never ends a process, never writes `servers.json` and opens no network port. It runs
as the user with least privilege, as the task does now.

### The task

The task keeps its name and its logon and unlock triggers. Its action becomes the keeper, and
the logon trigger repeats every 5 minutes. The task already ignores a new run while one is
running, so the repeats cost nothing while the keeper runs, and they bring it back within 5
minutes if it is ended too. Task Scheduler then shows the task as running.

### The stable launcher

- **One per instance.** The launcher holds a lock on its instance for as long as it runs. A
  second launcher exits at once and says which start is running, and `start` then waits for
  that start instead of failing. Today a second supervisor fails when it opens its control pipe.
- **A quick check.** The launcher checks only the files a start uses: the 19 modules that the
  supervisor and the bridge load, the three native helpers they run and the dashboard files they
  serve. Each entry point gets its own list, worked out when a version is staged and kept in
  `active.json`, so `status` also checks only what the CLI loads. An entry point whose imports
  cannot all be worked out keeps the full check, and so do install, upgrade, `doctor` and a
  start of a version whose `active.json` has no lists.
- **The same messages.** The launcher keeps the messages that the 2.1.x CLI waits for, so an
  older CLI can still start it.

### Seeing it and restarting it

The pictures in this section are mock-ups; the final look may differ.

**Start menu.** Setup adds an mcp-pacemaker entry to the user's Start menu, which needs no
administrator rights. It opens a small window that says what state the bridge is in, why and
since when. Open log is always there, and the other actions fit the state:

| State | Actions |
|---|---|
| Running | Open dashboard, Restart |
| Stopped by you | Start |
| Retrying or failed | Start now |
| Port in use | Try again |
| Held by an unfinished upgrade | Copy command, which copies the recovery command |
| Starting, stuck, or an upgrade under way | None |

Restart runs the same code as `mcp-pacemaker restart`.

![Start menu search for pacemaker](media/restart-and-status/start-menu.svg)

![The mcp-pacemaker window in six states](media/restart-and-status/status-window.svg)

**Notifications.** The keeper shows one Windows notification per incident:

- "mcp-pacemaker stopped unexpectedly at 16:38 and is running again." It waits up to a minute
  so it can add how many clients have not reconnected and need an MCP reload. It offers Open
  dashboard.
- "mcp-pacemaker could not start: port 8792 is in use by another program." It offers Details
  and Try again.

![The two notifications](media/restart-and-status/notifications.svg)

There is no notification for the user's own stop or start or for an upgrade, and at most one
every 10 minutes. A setting turns them off.

**CLI.** `status` shows the keeper's state, or works it out from the same records when there is
no keeper, and ends with the command that fixes it:

    mcp-pacemaker on :8792 is down since 16:38: it ended without a stop.
    The keeper is starting it again (try 2 of 5).
    Start it now: mcp-pacemaker start

    mcp-pacemaker on :8792 was stopped with mcp-pacemaker stop at 14:02.
    Start it: mcp-pacemaker start

    mcp-pacemaker on :8792 is held: an upgrade did not finish.
    Recover it: mcp-pacemaker upgrade --recover --instance <directory> --yes

`mcp-pacemaker restart` stops the bridge if it is up and starts it. `start`, `stop` and
`restart` print each step as it happens:

    $ mcp-pacemaker restart
    Stopping the bridge on :8792... stopped (3.1 s)
    Checking the package... done (0.2 s)
    Starting the supervisor... started
    Waiting for the bridge... answering (2.4 s)
    mcp-pacemaker is running on :8792.

Every managed install gets an `mcp-pacemaker` command on the user's PATH; setup asks before it
changes the PATH.

### Existing installs

Upgrades from 2.1.0–2.1.3 run the old upgrade code, which never touches the task or the
launcher. So the fixed version moves an install over the first time its supervisor starts,
after the bridge is listening. It adds the keeper to the instance, updates the instance's copy
of the launcher and registers the task again under the same name with the new action and
repeat. The old `launcher.vbs` stays until the keeper has run once. A failure is logged and
retried at the next start, and it never stops the bridge.

After a rollback to 2.1.x the keeper keeps working: it starts whatever version `active.json`
selects, and the launcher checks every file of a version without lists.

### Uninstall

`uninstall` stops the keeper before it removes the task, then removes the keeper, the Start menu
entry and the PATH entry that setup added.

### macOS and Linux

The launchd agent that `install` writes sets `KeepAlive` to false, so a killed supervisor stays
down until the next login. The systemd unit has `Restart=on-failure`, so `kill -9` restarts it
but `pkill node` does not: the supervisor treats that SIGTERM as a clean stop and exits with
status 0.

The supervisor will exit with an error when a signal ends it without a Pacemaker stop, and the
launchd agent gets `KeepAlive` with `SuccessfulExit` false. Both systems then restart it, while
`mcp-pacemaker stop` still exits cleanly and stays stopped. Notifications and a menu entry on
these systems are later work.

## Security

- The keeper runs as the user with least privilege and opens no network port. The Start menu
  entry reaches it over a local pipe that only the same user can open.
- The keeper reads `service-<port>.json`, which holds the supervisor's control token. It never
  logs or shows the token, and the notifications and the status window show no credentials.
- The keeper's copy in the instance comes only from a checked package version, as the
  launcher's copy does.
- A Restart from a window that was run as administrator is refused before it stops anything, so
  the bridge stays as it was. Today `stop` works as administrator but a start does not, because
  the supervisor and the bridge refuse elevated callers ([install](install.md)).
- The quick check skips only files that the process never loads.

## Validation

Reproduce the failure on 2.1.2 first, then repeat it on the fixed version, with the real servers
and live agent sessions rather than test servers:

1. `taskkill /f /t /im node.exe`: 2.1.2 stays down until an unlock. The fixed version serves
   again within about 10 seconds with one notification, and `status` shows the incident.
2. `mcp-pacemaker stop`, then the same kill, an unlock and a repeat of the task: the bridge
   stays stopped until `mcp-pacemaker start`.
3. End the keeper: the bridge carries on, and the keeper is back within 5 minutes. End the
   keeper and node together: the bridge is back within 5 minutes.
4. A busy upgrade (B22) while the keeper runs: no second start and no restart during the hold.
   A kill after the upgrade restarts the new version.
5. Another program on the port, and Node.js moved away: the state says so, with no restart loop.
6. A cold start after a reboot: the launcher's time with the quick check and with the full one.
7. An upgrade from 2.1.2 moves the install over, and a rollback to 2.1.2 keeps autostart working.
8. macOS and Linux: `pkill node` and `kill -9` restart it, and `mcp-pacemaker stop` does not.
9. A stale `service-<port>.json` whose `pid` now belongs to another node process, `start` while
   the keeper is starting, a sign-out and sign-in, and `uninstall`: no wrong wait, one bridge and
   no false failure, no notification, and no keeper left behind.

## Open questions

- Whether to add a tray icon as well, and whether it is on by default.
- The repeat interval: 5 minutes, or shorter.
- Whether `mcp-pacemaker start` should hand the start to a running keeper, so that a terminal
  never owns the bridge.
- What to do about a bridge that runs but has not answered for minutes.
