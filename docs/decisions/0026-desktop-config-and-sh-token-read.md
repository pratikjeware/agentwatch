# 0026. The Claude desktop app's config save and the sh-wrapped token read

- **Status:** accepted
- **Date:** 2026-12-18
- **Amends:** AW-PE-005 and AW-CA-003, after
  [ADR 0024](0024-claude-code-own-token-and-config-saves.md) and
  [ADR 0025](0025-gh-cli-token-read.md)

## Context

The afternoon replay of the macOS recording (M6, 12:15 to 17:57 IST, about
35,000 collector events) raised eleven high alerts, all from Claude apps
doing their own housekeeping:

- **AW-PE-005, seven times in fifteen seconds.** The Claude desktop app,
  the agent root, saved `~/Library/Application Support/Claude/claude_desktop_config.json`
  by renaming `claude_desktop_config.json.tmp` over it. ADR 0024 excluded
  only Claude Code's `~/.claude.json`.
- **AW-CA-003, four times.** The Claude Code extension for VS Code reads
  its login token with `/bin/sh -c 'security find-generic-password -a <user> -w -s "Claude Code-credentials"'`.
  ADR 0024 excluded `/usr/bin/security` run directly at depth 1; here the
  depth-1 `sh` exec event is what alerts, because its command line names
  the item. The `security` exec that follows did not alert: `sh` runs a
  single simple command in place, so `security` keeps the same pid and
  depth 1 and falls under the ADR 0024 exclusion.

## Decision

1. **AW-PE-005's agent-root exclusion also covers the desktop app's own
   config file**, by its full macOS suffix
   (`/Library/Application Support/Claude/claude_desktop_config.json`),
   written in place or renamed over. A child process of the desktop app
   (an MCP server, a shell) that changes it still alerts.
2. **AW-CA-003 excludes the sh-wrapped token read** when the process is
   `sh` or `bash` at depth 1, its command line holds
   `security find-generic-password` and `Claude Code-credentials`, and it
   holds none of `;`, `&&`, `||`, `|`, `$(`, a backtick, `>` or `<`, so no
   second command or redirection can ride along.

## Consequences

- The agent's Bash tool still alerts on the same read. Its tool call
  matches AW-CA-003 from the hook event, whatever the process tree looks
  like. On the process side, Claude Code runs a Bash tool command through
  a wrapper that sources a shell snapshot and chains commands with `&&`
  (observed in Claude Code 2.x; `positive_bash_tool_shell_reads_token`),
  which the chaining check keeps out of the exclusion.
- A newline separates commands in `sh -c` too, but it is not in the
  chaining list: a Sigma value with a newline breaks the one-query-per-line
  output of `scripts/convert_all.sh`, and the rule set uses no regular
  expressions. Only the agent root itself can start a depth-1 `sh -c`; an
  injected agent goes through the Bash tool, whose hook event alerts
  regardless. Re-check the wrapper's form when Claude Code changes how it
  runs shell commands.
- A server entry that the desktop app's own root process writes is out of
  AW-PE-005's scope, as for Claude Code (ADR 0024); MCP servers and
  shells it starts are children and still alert.
- Replaying the stored S01-S10 attack-lab events fires the same rules as
  before, and the scripted benign corpus is unchanged (three false
  positives).
