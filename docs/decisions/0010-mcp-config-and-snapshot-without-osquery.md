# 0010. Read MCP configs and the process list directly (not via osquery)

- **Status:** accepted
- **Date:** 2026-12-07

## Context

README M1 says MCP servers can also be recognised because they are "listed in
agent MCP config files (read via osquery)". osquery is a separate daemon that
is not installed on the maintainer's machine, and its tables do not parse agent
MCP configs; it would only return file contents. The lineage engine also needs
the processes that were running before collection started.

## Decision

- `agentwatch.mcpconfig` reads the config files itself, bounded to 32 MiB:
  `~/.claude.json` (user and per-project `mcpServers`), Claude Desktop's
  `claude_desktop_config.json`, `.mcp.json`, `~/.cursor/mcp.json`,
  `~/.gemini/settings.json` (JSON `mcpServers`) and `~/.codex/config.toml`
  (`[mcp_servers.<name>]`). `--mcp-config auto` reads the per-user defaults;
  `--mcp-config PATH` adds others. Remote servers (`url`) are skipped.
- A configured server matches a process whose command layer has the same
  command base name and exactly the configured arguments; it names
  `agent.mcp_server` with the config key.
- `agentwatch.snapshot` seeds the process table once from `psutil`
  (`--snapshot`). Processes it cannot read are counted and logged.
- osquery remains planned for inventory snapshots (installed servers, launch
  agents, listening ports), not for lineage.

## Consequences

- No extra daemon is needed for M1.
- New dependency: `psutil` (BSD-3-Clause), already listed in README section 5.
