# Usage

All commands run from the repository root (`uv run agentwatch ...`). Every
command has `--help`. Commands exit `0` on success and `1` on any validation or
input error, with the reason logged to stderr; results go to stdout.

## Global options

| Option | Default | Effect |
|---|---|---|
| `--log-format text\|json` | `text` | Diagnostic log format on stderr. `json` emits one object per line with `time`, `level`, `logger`, `message` and any extra fields |
| `--verbose`, `-v` | off | Log at DEBUG instead of INFO |

Global options go before the command group:
`uv run agentwatch --log-format json backlog validate`.

## `agentwatch collect`

Reads sensor output (JSON Lines), attributes each event to the AI agent that
caused it, keeps the events that matter and writes common-schema NDJSON
([event schema](schema.md)).

| Option | Default | Effect |
|---|---|---|
| `--source eslogger\|tetragon` | required | Input format |
| `--input FILE`, `-i` | `-` (stdin) | Sensor JSON Lines |
| `--out FILE`, `-o` | `-` (stdout) | NDJSON output; parent directories are created |
| `--snapshot` | off | Seed lineage from the processes already running (recommended for live use) |
| `--mcp-config PATH\|auto` | none | Learn MCP server commands from agent config files; `auto` reads the per-user defaults; repeatable |
| `--all` | off | Emit every supported event, not only agent activity and sensitive paths |
| `--signatures FILE` | built-in | Lineage signature YAML ([configuration](configuration.md#lineage-signatures)) |
| `--strict` | off | Stop with exit 1 at the first malformed or oversized line instead of skipping it |

What is kept: every exec, file and network event whose process descends from
an agent root, plus file events on sensitive paths from any process. Fork and
exit records only maintain the process table. Electron helper processes
(`* Helper (...)`) are kept only when they touch a sensitive path.

### Live on macOS

The terminal needs Full Disk Access ([installation](installation.md#macos-eslogger)):

```bash
sudo eslogger exec fork exit open write create rename unlink \
  | uv run agentwatch collect --source eslogger --snapshot --mcp-config auto \
      --out ~/agentwatch/events.ndjson
```

Stop with Ctrl+C. `eslogger` suppresses events from its own process group, so
the collector in the same pipeline does not log itself.

### Live on Linux (Tetragon)

```bash
sudo tetra getevents -o json \
  | uv run agentwatch collect --source tetragon --snapshot --out events.ndjson
```

### Trying it without a sensor

`examples/` holds small synthetic captures of a Claude Code session:

```console
$ uv run agentwatch collect --source eslogger -i examples/eslogger-claude-session.ndjson -o events.ndjson
INFO agentwatch.cli: lineage engine ready
INFO agentwatch.cli: collection finished: 13 lines read, 5 events written to events.ndjson, 2 filtered out, 1 ignored, 0 malformed
$ jq -c '[.event.action, .process.name, .agent.name, .agent.depth]' events.ndjson
["exec","zsh","claude_code",1]
["exec","ls","claude_code",2]
["exec","cat","claude_code",2]
["open","cat","claude_code",2]
["open","vim",null,null]
```

The last event is `vim` (started from Terminal, not by an agent) opening
`~/.ssh/id_ed25519`: kept because the path is sensitive, with no `agent` field.

Malformed lines are counted and logged with their line number and the field at
fault, for example
`WARNING agentwatch.collect: skipping malformed line` with
`reason: process.start_time: expected a non-empty string` in JSON log format.

## `agentwatch schema export`

Writes `schema/agentwatch_event.schema.json` from the event models.

| Option | Default | Effect |
|---|---|---|
| `--out FILE` | `schema/agentwatch_event.schema.json` | Schema file |
| `--check` | off | Do not write; exit 1 if the file differs (CI uses this) |

## `agentwatch schema validate`

Checks every line of one or more NDJSON files against the schema; exit 1 if any
line is invalid.

```console
$ uv run agentwatch schema validate events.ndjson
events.ndjson: 5 events, 0 invalid
```

| Option | Default |
|---|---|
| `--schema FILE` | `schema/agentwatch_event.schema.json` |

## `agentwatch version`

```console
$ uv run agentwatch version
agentwatch 0.1.0
```

## `agentwatch backlog validate`

Checks `backlog/rules.yaml` against its schema and every ATT&CK, ATLAS and OWASP
identifier against the catalogue in `mappings/`.

| Option | Default |
|---|---|
| `--backlog FILE` | `backlog/rules.yaml` |
| `--mappings DIR` | `mappings` (every `*.yaml` in it is merged) |

```console
$ uv run agentwatch backlog validate
INFO agentwatch.cli: backlog valid
OK: 35 rules, all mappings verified
```

All problems are reported at once:

```console
$ uv run agentwatch backlog validate --backlog broken.yaml
ERROR agentwatch.cli: broken.yaml: 2 problem(s):
- AW-CA-001: attack identifier T1562.001 is not catalogued
- AW-MCP-009: category credential_access requires the AW-CA- prefix
$ echo $?
1
```

## `agentwatch backlog docs`

Renders the [detection backlog](reference/backlog.md) page.

| Option | Default | Effect |
|---|---|---|
| `--backlog FILE` | `backlog/rules.yaml` | |
| `--mappings DIR` | `mappings` | |
| `--out FILE` | `docs/reference/backlog.md` | Page to write |
| `--check` | off | Do not write; exit 1 if the file differs from what would be written |

```console
$ uv run agentwatch backlog docs --check
INFO agentwatch.cli: docs/reference/backlog.md is up to date
```

## `agentwatch backlog issues`

Renders GitHub issue payloads as JSON: `labels` (every label needed) and
`issues` (one object per rule with `rule_id`, `title`, `body`, `labels`).

| Option | Default | Effect |
|---|---|---|
| `--backlog FILE` | `backlog/rules.yaml` | |
| `--mappings DIR` | `mappings` | |
| `--out FILE` | stdout | Write JSON to a file instead |

```console
$ uv run agentwatch backlog issues | jq -r '.issues[0].title'
[AW-CA-001] Agent reads cloud credential files
```

## `agentwatch mappings refresh`

Rebuilds `mappings/techniques.yaml` from local copies of the upstream MITRE
releases, keeping only the identifiers the backlog references.

| Option | Default | Effect |
|---|---|---|
| `--attack FILE` | required | ATT&CK Enterprise STIX 2.1 bundle (`enterprise-attack.json`) |
| `--atlas FILE` | required | ATLAS release YAML, format 6 (`ATLAS-2026.11.yaml`) |
| `--backlog FILE` | `backlog/rules.yaml` | Which identifiers to include |
| `--out FILE` | `mappings/techniques.yaml` | Catalogue to write |
| `--check` | off | Do not write; exit 1 if the file differs |

```console
$ uv run agentwatch mappings refresh --attack upstream/enterprise-attack.json \
    --atlas upstream/ATLAS-2026.11.yaml
INFO agentwatch.cli: wrote mappings/techniques.yaml
```

A revoked identifier fails with its replacement:

```console
ERROR agentwatch.cli: unusable identifiers:
- T1562.001: revoked in ATT&CK 20.1 (replaced by T1685)
```

See [development](development.md#refreshing-the-framework-mappings) for the
download commands.

## `scripts/file_backlog_issues.sh`

Files one issue per rule that does not have one yet, creating the labels and the
M4 milestone first. Safe to re-run.

```console
$ scripts/file_backlog_issues.sh pratikjeware/agentwatch --dry-run
create label: detection-rule
...
done: 35 to create, 0 already filed (dry run: true)
```
