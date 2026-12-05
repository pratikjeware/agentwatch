# 0005. Track MCP revision 2026-07-28 (no `initialize` handshake)

- **Status:** accepted
- **Date:** 2026-12-05

## Context

README sections 7 and M2 assume MCP's `initialize` handshake: the common schema
lists `mcp.method` values `tools/call|tools/list|initialize`, and mcp-tap logs
`initialize`. MCP specification revision **2026-07-28** made the protocol
stateless:

- the `initialize` / `notifications/initialized` handshake and protocol-level
  sessions (`Mcp-Session-Id`) are removed;
- each request carries protocol version and client capabilities in `_meta`;
- servers must implement `server/discover` to advertise versions, capabilities
  and identity;
- `tools/list` results should be deterministic and carry caching hints;
- change notifications move to `subscriptions/listen`.

Agents and servers that speak 2025-11-25 or earlier still use `initialize`, and
both generations will coexist on developer machines for a long time.

## Decision

- The common schema's `mcp.method` is an open string; documented values are
  `server/discover`, `initialize` (legacy), `tools/list`, `tools/call` and
  `subscriptions/listen`.
- mcp-tap (M2) records server identity from whichever of `server/discover`,
  `initialize` or a result's `_meta` (`io.modelcontextprotocol/serverInfo`)
  arrives first, and records the negotiated protocol version per message.
- Rug-pull detection (AW-MCP-001) keys description hashes on
  (server identity, tool name), never on a session ID.

## Consequences

- README sections 7 and M2 are updated accordingly.
- M2 tests must cover both a legacy `initialize` exchange and a stateless
  2026-07-28 exchange.
