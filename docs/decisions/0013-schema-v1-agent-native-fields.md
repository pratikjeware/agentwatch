# 0013. Optional schema v1 fields for agent-native telemetry

- **Status:** accepted
- **Date:** 2026-12-07

## Context

Schema v1 (README section 7) already had `tool.*` and `mcp.*` for M2. Building
the hook logger and mcp-tap showed that rules in the backlog need facts the
schema could not hold: whether a tool call failed, which call a result belongs
to, the session's working directory (AW-AG-002), the agent's permission mode,
Claude's own session id, the first-seen hash for rug pulls (AW-MCP-001), and
the description text for injection markers (AW-MCP-002).

## Decision

Add only **optional** fields, so every M1 event stays valid and the version
stays `1`. Names follow ECS where it has one.

| Field | Why |
|---|---|
| `event.category: agent_session` | Prompts and session start/end are agent activity but not tool calls |
| `event.outcome` (`success`, `failure`) | ECS; failed tool calls and JSON-RPC errors |
| `event.reason` | ECS; session start source, session end reason, `interrupted` |
| `process.working_directory` | ECS; the session `cwd` on hook events |
| `agent.conversation_id`, `agent.model`, `agent.permission_mode` | Claude's session UUID (changes on `/clear`), model and permission mode (`bypassPermissions` is a signal) |
| `tool.use_id`, `tool.duration_ms` | Pair a call with its result; runaway detection |
| `mcp.direction`, `mcp.id`, `mcp.protocol_version`, `mcp.server_info.{name,version}`, `mcp.error_code` | Message context for mcp-tap |
| `mcp.definition_hash`, `mcp.first_description_hash`, `mcp.description_changed`, `mcp.definition_changed`, `mcp.tool_description` | Rug pull and injection rules as single-event Sigma rules (ADR 0012) |
| `message` | ECS; the submitted prompt, redacted and truncated |

New `event.action` values: `tool_call`, `tool_result`, `prompt_submit`,
`session_start`, `session_end` (hook logger); `server_info`, `tools_list`,
`tool_call`, `tool_result`, `request`, `response`, `notification` (mcp-tap).

## Consequences

- `schema/agentwatch_event.schema.json` is regenerated; existing consumers keep
  working.
- `agent.session_id` keeps its M1 meaning (the agent root process instance)
  for every source, so hook, mcp-tap and sensor events join on it.
