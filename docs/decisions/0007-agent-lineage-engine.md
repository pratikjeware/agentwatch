# 0007. Agent lineage engine: process keys, root selection and session ids

- **Status:** accepted
- **Date:** 2026-12-07

## Context

README section 4 makes lineage tagging the core of AgentWatch: every event gets
`agent.name`, `agent.session_id` and `agent.depth` by walking pid to ppid up to
a known agent root. Several details were left open:

- pids are reused, and a process whose parent exits is reparented to
  `launchd`/`init`, so the current ppid is not a reliable parent link;
- agents nest (Claude Code bundled inside the Claude desktop app; an agent can
  start another agent);
- operating-system telemetry has no agent session id;
- agents and MCP servers are usually scripts run by an interpreter (`node`,
  `python3`, `/usr/bin/env node npx ...`), so the executable name alone does not
  identify them;
- the collector often starts after the agent did.

On the maintainer's Mac the real tree for a shell command run by Claude Code is
`Claude.app/Contents/MacOS/Claude` > `disclaimer` > `.../claude.app/Contents/MacOS/claude`
> `zsh -c ...` > `ls`.

## Decision

- **Keys.** A process is `(pid, start_time)`. A new start time for a known pid
  replaces the record; an older one is ignored as stale. A parent link is only
  made if the parent started no later than the child, within a 100 ms tolerance
  that absorbs precision differences (eslogger microseconds, Tetragon
  nanoseconds, psutil snapshots on Linux with 10 ms clock ticks).
- **Links are recorded once.** A child keeps the parent link recorded at fork
  (or first sight). Exited records stay while they have children in the table
  and are collected with the last one, so a reparented child is still
  attributed to its agent.
- **Bounded.** The table holds `max_processes` records (default 65,536); on
  overflow exited records go first, then the oldest. Parent walks stop after
  64 hops or on a cycle.
- **Nearest root wins.** The nearest ancestor (or the process itself) that
  matches an agent signature is the root, so Claude Code inside the desktop app
  is `claude_code`, not `claude_desktop`. Depth counts hops from that root (the
  root is depth 0).
- **Session id** is `<agent>-<root pid>-<root start time, UTC>`, for example
  `claude_code-46482-20261205T140442Z`. It identifies the agent process
  instance. M2 hooks run as children of the agent process, so the hook logger
  can relate Claude Code's own session UUID to this id through the root pid.
- **Command layers.** Signatures match "command layers": the executable, then
  `argv[0]`, then, while the current command is a configured interpreter, the
  first non-option argument. This recognises `node .../@anthropic-ai/claude-code/cli.js`,
  `python3 -m aider` and `env node npx -y <package>` without special cases.
- **MCP servers.** Below the root, the process nearest the root that matches an
  MCP signature (or a server declared in an agent's MCP config, ADR 0010) names
  `agent.mcp_server` for itself and its descendants. Generic launcher rules
  (`npx`, `bunx`, `uvx`) require `mcp` or `modelcontextprotocol` in the
  arguments, so `uvx ruff` run by an agent is not labelled a server.
- **Signatures in YAML** (`agentwatch/data/lineage.yaml`), replaceable with
  `--signatures`, so new agents need no code change.

## Consequences

- An agent's own events (for example Claude Code reading `~/.aws/credentials`
  with its Read tool) are attributed at depth 0, which M4 rules need.
- A nested agent loses its outer parent in `agent.*`; the full chain is still
  recoverable from `process.parent` links in the event stream.
- Processes started before the collector are attributed only if a snapshot
  (`--snapshot`) or a later event reveals their ancestry.
