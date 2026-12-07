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
| `event.category` | `process`, `file`, `network`, `agent_tool`, `mcp` | Kind of activity |
| `event.action` | lowercase word | See [actions](#actions) |
| `event.source` | `eslogger`, `tetragon`, `claude_hooks`, `mcp_tap`, `osquery` | Producing sensor |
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
| `tool.*`, `mcp.*` | | Reserved for M2 (Claude Code hooks, mcp-tap) |

## Actions

| Source | Actions emitted |
|---|---|
| eslogger | `exec`, `open`, `write`, `create`, `rename`, `unlink` (`fork` and `exit` only maintain lineage) |
| Tetragon | `exec`, `open` (`security_file_open`), `read`/`write` (`security_file_permission`), `connect` (`tcp_connect`) |

## Validating files

```console
$ uv run agentwatch schema validate events.ndjson
events.ndjson: 5 events, 0 invalid
```

`schema validate` uses `jsonschema` against the committed file, independently
of the pydantic models, and reports the most relevant error per invalid line.
