# Event schema (v1)

Every source is normalised into one event shape, defined by the pydantic models
in `collector/agentwatch/schema.py`. The JSON Schema
[`schema/agentwatch_event.schema.json`](https://github.com/pratikjeware/agentwatch/blob/main/schema/agentwatch_event.schema.json)
is generated from those models (`agentwatch schema export`) and CI fails if the
two drift apart. Field names follow the Elastic Common Schema (ECS) where one
exists, so Sigma rules convert to OpenSearch, Splunk and Kusto with simple
mappings.

Fields that are unknown for an event are left out rather than written as
`null`.

## Example

`ls -la` run by Claude Code through `zsh -c` (from
`examples/eslogger-claude-session.ndjson`):

```json
{
  "@timestamp": "2026-12-05T10:00:02.001000Z",
  "event": {"category": "process", "action": "exec", "source": "eslogger"},
  "host": {"name": "mbp-lab", "os": "macos"},
  "user": {"id": 501, "name": "dev"},
  "process": {
    "pid": 500, "ppid": 400, "name": "ls", "executable": "/bin/ls",
    "args": ["ls", "-la"], "command_line": "ls -la",
    "start": "2026-12-05T10:00:02Z",
    "parent": {"pid": 400, "name": "zsh", "executable": "/bin/zsh"}
  },
  "agent": {
    "name": "claude_code",
    "session_id": "claude_code-300-20261205T100000Z",
    "depth": 2,
    "root_pid": 300
  }
}
```

## Fields

| Field | Type | Meaning |
|---|---|---|
| `@timestamp` | RFC 3339 with timezone | When the event happened (sensor time) |
| `event.category` | `process`, `file`, `network`, `agent_tool`, `agent_session`, `mcp` | Kind of activity |
| `event.action` | lowercase word | See [actions](#actions) |
| `event.source` | `eslogger`, `tetragon`, `strace`, `claude_hooks`, `mcp_tap`, `osquery` | Producing sensor (`strace`: the attack lab's sensor, ADR 0021) |
| `host.name` | string | Tetragon `node_name`, else `AGENTWATCH_HOST_NAME`, else the system host name |
| `host.os` | `macos`, `linux` | |
| `user.id` / `user.name` | integer / string | Effective uid of the acting process and its name (omitted if not in the passwd database) |
| `process.pid` / `process.ppid` | integer | |
| `process.name` | string | Base name of `process.executable` |
| `process.executable` | string | Absolute path of the image |
| `process.args` | list of strings | Full argument vector including `argv[0]`; omitted when the sensor did not report it |
| `process.command_line` | string | `args` joined with shell quoting (Tetragon: binary plus its argument string, verbatim) |
| `process.start` | RFC 3339 | Process start (fork) time |
| `process.parent.pid` / `.name` / `.executable` | | Parent from the lineage process table |
| `process.code_signature.signing_id` / `.team_id` | string | macOS code signature |
| `file.path` | string | File touched |
| `file.operation` | `open`, `read`, `write`, `create`, `rename`, `delete` | `open` when the sensor cannot tell read from write |
| `file.target_path` | string | Destination of a rename |
| `destination.ip` / `.port` / `.domain` | | Remote end of a connection |
| `agent.name` | string | Agent signature name: `claude_code`, `claude_desktop`, `cursor`, `gemini_cli`, `codex`, `aider`, `goose`, or a custom one |
| `agent.session_id` | string | `<agent>-<root pid>-<root start UTC>`: the agent process instance ([ADR 0007](decisions/0007-agent-lineage-engine.md)) |
| `agent.depth` | integer ≥ 0 | Process hops from the agent root (the root itself is 0) |
| `agent.root_pid` | integer | Pid of the agent root |
| `agent.mcp_server` | string | MCP server the process belongs to, if any |
| `agent.conversation_id` | string | Claude Code's own `session_id` (a UUID that changes on `/clear`); hook events only |
| `agent.model` / `agent.permission_mode` | string | Model and permission mode the agent reported (`default`, `plan`, `acceptEdits`, `auto`, `dontAsk`, `bypassPermissions`) |
| `event.outcome` | `success`, `failure` | Tool result or MCP response outcome |
| `event.reason` | string | Session start source (`startup`, `resume`, `clear`, `compact`, `fork`), session end reason, or `interrupted` |
| `process.working_directory` | string | Hook events: the session's `cwd` |
| `tool.name` | string | `Bash`, `Read`, `mcp__github__create_issue`, ... (hooks); the MCP tool name (mcp-tap) |
| `tool.input` | object | Tool arguments; every string redacted and cut to 4,096 characters |
| `tool.response_excerpt` | string | Start of the response or error (2,048 characters), redacted |
| `tool.use_id` / `tool.duration_ms` | string / number | Pairs a call with its result; run time |
| `mcp.method` | string | JSON-RPC method (`server/discover`, `initialize`, `tools/list`, `tools/call`, ...); `unknown` for a response whose request was not seen |
| `mcp.server` | string | Server name from the agent's config (`--name`) |
| `mcp.tool_name` | string | Tool of a `tools/list` entry or `tools/call` |
| `mcp.description_hash` / `mcp.definition_hash` | hex SHA-256 | Of the tool description / of the whole tool object as canonical JSON |
| `mcp.first_description_hash` | hex SHA-256 | Description hash when (server, tool) was first seen |
| `mcp.description_changed` / `mcp.definition_changed` | boolean | Differs from first seen: a rug pull (AW-MCP-001) |
| `mcp.tool_description` | string | The description, redacted and truncated (AW-MCP-002) |
| `mcp.direction` | `client_to_server`, `server_to_client` | Which way the message went |
| `mcp.id` | string | JSON-RPC id |
| `mcp.protocol_version` | string | Version the client sent (`_meta`) or the server chose (`initialize`) |
| `mcp.server_info.name` / `.version` | string | What the server says it is (self-reported, not trusted) |
| `mcp.error_code` | integer | JSON-RPC error code |
| `message` | string | Submitted prompt (redacted, 2,048 characters) |

The fields added in M2 are optional, so M1 events remain valid
([ADR 0013](decisions/0013-schema-v1-agent-native-fields.md)).

## Actions

| Source | Actions emitted |
|---|---|
| eslogger | `exec`, `open`, `write`, `create`, `rename`, `unlink` (`fork` and `exit` only maintain lineage) |
| Tetragon | `exec`, `open` (`security_file_open`), `read`/`write` (`security_file_permission`), `connect` (`tcp_connect`) |
| strace | `exec`, `open` (`read` or `write` operation from the open flags), `rename`, `unlink`, `connect` (TCP, including failed attempts) (`fork` and `exit` only maintain lineage) |
| claude_hooks | `tool_call` (PreToolUse), `tool_result` (PostToolUse, PostToolUseFailure), `prompt_submit`, `session_start`, `session_end`; any other hook event as its snake-case name |
| mcp_tap | `server_info` (`server/discover`, `initialize`, or a changed `serverInfo`), `tools_list` (one per tool), `tool_call`, `tool_result`, and `request`, `notification`, `response` for everything else |

## Agent-native events

The hook logger and mcp-tap write events in the same schema. Both attribute
themselves to the agent with the M1 lineage engine, so `agent.session_id`
matches the sensor events of the same agent process. A Claude Code tool call
of an MCP tool, from `examples/claude-hooks-session.ndjson` (recorded live on
2026-12-07, host and user names replaced):

```json
{
  "@timestamp": "2026-12-07T12:38:58.042035Z",
  "event": {"category": "agent_tool", "action": "tool_result", "source": "claude_hooks", "outcome": "success"},
  "process": {"pid": 17675, "name": "claude", "working_directory": "/Users/dev/Public/agentwatch", "...": "..."},
  "agent": {
    "name": "claude_code", "session_id": "claude_code-17675-20261207T123854Z", "depth": 0,
    "root_pid": 17675, "conversation_id": "6ef2b8d8-6c0e-48b8-8789-8b6a42e3e560",
    "permission_mode": "default"
  },
  "tool": {
    "name": "mcp__echo__echo", "input": {"text": "hello from M2"},
    "response_excerpt": "[{\"type\": \"text\", \"text\": \"hello from M2\"}]",
    "use_id": "toolu_01BiHyEaNbvMGbMtvECymEop", "duration_ms": 14.0
  },
  "mcp": {"method": "tools/call", "server": "echo", "tool_name": "echo"}
}
```

The same call seen by mcp-tap (`examples/mcp-tap-session.ndjson`) has
`event.source: mcp_tap`, the server process as `process`, `agent.depth: 2`
and `agent.mcp_server: echo`, and the same `agent.session_id`.

## Validating files

```console
$ uv run agentwatch schema validate events.ndjson
events.ndjson: 5 events, 0 invalid
```

`schema validate` uses `jsonschema` against the committed file, independently
of the pydantic models, and reports the most relevant error per invalid line.
