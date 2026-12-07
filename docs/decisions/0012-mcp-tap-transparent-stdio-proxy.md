# 0012. mcp-tap: a transparent stdio proxy keyed on the configured server name

- **Status:** accepted
- **Date:** 2026-12-07

## Context

README M2 asks for mcp-tap, a stdio proxy placed in front of an MCP server
command in the agent's MCP config, which logs `server/discover` or legacy
`initialize`, `tools/list` (with a SHA-256 per tool description), `tools/call`
and truncated responses, and keeps first-seen description hashes in SQLite for
rug-pull detection (AW-MCP-001). The MCP stdio transport (revision
2026-07-28, checked 2026-12-07) sends one JSON-RPC message per line with no
embedded newlines; the server may log to stderr; shutdown is the client closing
the server's stdin. Claude Code 2.1.335 was observed to open with
`server/discover` and send `_meta["io.modelcontextprotocol/protocolVersion"]`
on every request.

## Decision

1. **A CLI command:** `agentwatch tap --name <server> -- <command> [args]`,
   replacing README's `python mcp_tap.py ...`, for the same reasons as
   ADR 0011 (one tested code path).
2. **Forward first, byte for byte.** Each line is written on and flushed
   before it is parsed, and the tap never re-serialises a message. A line that
   is not JSON-RPC is forwarded and counted, never "fixed". Lines over 16 MiB
   are forwarded in pieces and not parsed. The child's stderr is inherited.
3. **Logging failures never break the server.** If the event log or tool store
   fails, the error goes to stderr (the agent's MCP log) and a counter, and
   forwarding continues. Breaking a user's MCP server would get the tap
   removed, which is worse than a gap that is reported.
4. **Exit and signals:** the tap exits with the server's status (128 + N if
   the server was killed by signal N) and forwards SIGTERM, SIGINT and SIGHUP
   to it. When the agent closes the tap's stdin, the tap closes the server's.
5. **Identity is the configured name.** Rug-pull state is keyed on
   (`--name`, tool name). The name the server reports (`serverInfo`, from
   either generation) is recorded as `mcp.server_info` but never used as a
   key: it is self-reported and the 2026-07-28 specification says it should
   not drive security decisions. A malicious server cannot reset its history
   by renaming itself.
6. **Two hashes per tool.** `mcp.description_hash` is the SHA-256 of the
   description (README section 7). `mcp.definition_hash` hashes the whole
   tool object as canonical JSON (sorted keys), because poisoning can also hide
   in parameter descriptions of `inputSchema`. Each `tools_list` event carries
   `description_changed`, `definition_changed` and `first_description_hash`,
   so AW-MCP-001 becomes a single-event Sigma rule. The redacted, truncated
   description is logged as `mcp.tool_description` for AW-MCP-002.
7. **SQLite store** (`~/.agentwatch/mcp-tools.sqlite`, `0600`): one row per
   (server, tool) with first and last hashes and times. SQLite serialises
   concurrent taps; writers wait up to 5 s for the lock.
8. **Lineage.** The tap attributes itself like the hook logger (ADR 0011) and
   gives its events the server process (its child) as `process`, at the tap's
   depth plus one, with `agent.mcp_server` set to `--name`. A new MCP
   signature (`name_from: option`, `option: --name`) makes the M1 collector
   name sensor events from a tapped server after its configured name instead
   of `agentwatch`.
9. Starting the configured command needs `subprocess`, which ruff flags as
   `S603` whatever the input; the one suppression is tracked in issue #38.

## Consequences

- Both protocol generations, JSON-RPC batches and server-to-client requests
  (legacy sampling) are paired and logged; tests cover each.
- Only stdio servers can be tapped. Streamable HTTP servers need a network
  proxy, recorded as a gap in the M2 report.
- The first `tools/list` after the tap is installed defines "first seen"; a
  server that was already poisoned then is caught by AW-MCP-002, not
  AW-MCP-001.
