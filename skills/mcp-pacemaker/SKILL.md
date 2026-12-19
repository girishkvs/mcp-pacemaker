---
name: mcp-pacemaker
description: Check, diagnose and operate MCP Pacemaker, the local bridge that keeps stdio MCP servers running outside the editor or CLI. Use when MCP tools fail, disconnect, time out or are missing; when the user asks whether their MCP servers or the Pacemaker bridge are up; to read bridge logs; after edits to ~/.mcp-pacemaker/servers.json; or when the user wants to set up, wire, upgrade or remove mcp-pacemaker.
---

# MCP Pacemaker

MCP Pacemaker (`mcp-pacemaker` on npm) runs stdio MCP servers as children of one long-lived
local bridge and exposes each server over Streamable HTTP (`http://127.0.0.1:8791/<name>/mcp`)
or HTTP+SSE (`/<name>/sse`). Editors and agent CLIs connect to the bridge, so a host exiting no
longer kills the servers. Server definitions live in `~/.mcp-pacemaker/servers.json`.

Check that it is installed with `mcp-pacemaker --version`. If it is missing, tell the user it
installs with `npm install -g mcp-pacemaker` (Node 22 or 24, run as a normal user). Do not
install it unless the user asks.

## Safe to run

These commands only read state:

| Command | Use it to |
|---|---|
| `mcp-pacemaker status` | See bridges, wired hosts, servers, and any server currently failing |
| `mcp-pacemaker doctor` | Diagnose config, bridge reachability and host wiring |
| `mcp-pacemaker logs --since 2h [--server <name>] [--grep <text>]` | Read the durable bridge log |
| `mcp-pacemaker plan --client <host>` | Show what `install` would change, without writing |
| `mcp-pacemaker emit --client <host>` | Print host config entries, without writing |
| `mcp-pacemaker prewarm [--json]` | Show pre-warming candidates and measured process starts |
| `mcp-pacemaker update-check [--json]` | Compare the installed version with its npm channel |
| `mcp-pacemaker upgrade --to <version> --plan` | Show an upgrade plan without changing anything |
| `mcp-pacemaker upgrade --self` | Print the exact-version update steps for the installed major, without updating |

Anything not in this table can change something; ask first.

Never run bare `mcp-pacemaker`: without an existing install it starts the setup wizard. Use
`status`. Do not run `top` (interactive terminal UI), `dashboard` (opens a browser) or
`logs --follow` (runs until interrupted); suggest them to the user instead.

## When MCP tools fail

1. Run `mcp-pacemaker status`. It names any server that is failing.
2. Run `mcp-pacemaker doctor` for config, reachability and wiring problems.
3. Read the server's recent log: `mcp-pacemaker logs --since 1h --server <name>`.
4. Report what you found and the fix you propose. If the bridge is stopped, ask before running
   `mcp-pacemaker start`: `stop` holds auto-start, so the stop may have been deliberate.

## Editing servers.json

The bridge watches `servers.json` and applies a saved edit by itself; `mcp-pacemaker reload`
applies it explicitly. Only servers whose definition changed are restarted. A file that does
not parse is rejected whole and the bridge keeps the last good config, so check `status` or
`logs` after an edit. A newly added server also needs a host entry: rerun
`install --client <host>` for each wired host, or print the entries with `emit`.

## Ask before changing the machine

Run these only when the user asked for that change. Show the command first.

- `init`, `import`, `install`: write `servers.json`, rewrite host config files, register OS
  auto-start and start the bridge. JSON and TOML host files get a `.bak`; native Claude Code
  registrations do not. Run `plan` first. Only `init` asks for confirmation: keep its prompt
  (no `--yes`) unless the user asks. `import` and `install` write at once.
- `uninstall`: stops managed bridges, removes auto-start and restores available `.bak` copies.
- `start`, `stop`, `reload`.
- `upgrade` in any form except `--plan` and `--self`. Bare `upgrade` rewrites the config of
  every wired host and starts bridges, with no prompt. `upgrade --to <version>` may end open
  sessions and calls in progress; show the `--plan` output first. `--recover`, `--sxs` and
  `--fix-legacy-access` also change the install.
- `prewarm --enable`, `--disable`, `--undo`, and shared mode in `servers.json`: how server
  processes are shared is the user's decision. Explain the trade-off; never turn it on yourself.

The bridge refuses to start from an administrator or root shell. Do not work around that.

## Hosts

Host ids for `--client`: `vscode`, `cursor`, `claude` (Claude Desktop), `claude-code`,
`copilot-cli`, `codex`, `gemini`. `import --from` accepts `vscode`, `cursor`, `claude`,
`copilot-cli` and `gemini`; Claude Code and Codex are wiring targets only.

Command reference: https://github.com/girishkvs/mcp-pacemaker/blob/main/docs/operations.md
