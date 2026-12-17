# Configuration

Behaviour is configured through CLI options (see [usage](usage.md)), the
collector settings below, and the files described on this page.

## Collector settings

Typed with `pydantic-settings` (`collector/agentwatch/settings.py`). Sources,
in increasing precedence: defaults, a `.env` file in the working directory,
`AGENTWATCH_*` environment variables, then command-line options.
[`.env.example`](https://github.com/pratikjeware/agentwatch/blob/main/.env.example)
lists them all; none is a secret.

| Variable | Type | Default | Effect |
|---|---|---|---|
| `AGENTWATCH_SIGNATURES` | path | built-in `agentwatch/data/lineage.yaml` | Lineage signature file (`--signatures` overrides) |
| `AGENTWATCH_HOST_NAME` | string | system host name | `host.name` for sources that do not report one (Tetragon reports `node_name`) |
| `AGENTWATCH_MAX_LINE_CHARS` | int, 1024 to 67,108,864 | 1,048,576 | Longer input lines are skipped and counted as oversized |
| `AGENTWATCH_MAX_PROCESSES` | int, 128 to 4,194,304 | 65,536 | Lineage process-table bound; on overflow exited records are evicted first, then the oldest |

## Lineage signatures

`collector/agentwatch/data/lineage.yaml` decides which processes are agent
roots, which are MCP servers, which are too noisy to report, and which paths
are sensitive. Copy it and pass `--signatures` to change it. The design is in
[ADR 0007](decisions/0007-agent-lineage-engine.md).

**Command layers.** Matching looks at each process as a list of command
layers: the executable, then `argv[0]` (if different), then, while the current
command is an `interpreters` entry, the first non-option argument. For
`/usr/bin/env node /opt/homebrew/bin/npx -y @scope/pkg` the layers are `env`,
`node` and `npx`, and the `npx` layer's arguments are `-y @scope/pkg`.

**Matchers** hold when one layer satisfies every condition given (at least
one is required):

| Key | Meaning |
|---|---|
| `command` | Exact base name of the layer's command |
| `command_regex` | Regex that must fully match the command name |
| `arg_regex` | Regex searched in each of the layer's arguments; one hit is enough |
| `executable_regex` | Regex searched in the process's executable path |

| Top-level key | Type | Meaning |
|---|---|---|
| `interpreters` | list of regex (full match) | Commands that run the command named by their first non-option argument |
| `agents` | list of `{name, description, match: [matcher...]}` | Agent roots; `name` is lowercase `[a-z][a-z0-9_]*`, unique; the first signature that matches wins |
| `mcp_servers` | list of `{description, match: matcher, name_from, option}` | MCP servers below an agent root; `name_from` is `first_arg` (first non-option argument after the command, version suffix removed), `command`, or `option` (the value of the option named by `option`, such as mcp-tap's `--name`; arguments after `--` are not searched) |
| `quiet_processes` | list of matchers | Processes whose own events are dropped unless the path is sensitive; descendants are unaffected |
| `sensitive_paths` | list of globs | `*` matches anything including `/`, `?` one character, a leading `~/` any home directory (`/Users/*`, `/home/*`, `/root`, `/var/root`) |

Built-in agents: `claude_code`, `claude_desktop`, `cursor`, `gemini_cli`,
`codex`, `aider`, `goose`, and `agentwatch_victim` (the attack lab's victim
agent, `agentwatch scenario victim`; it only ever runs in the lab sandbox).

## Agent-native logs (hook logger and mcp-tap)

The hook logger and mcp-tap take settings only from their command-line
options, which live in the user's own Claude Code settings and MCP config.
They read no `.env` file and no `AGENTWATCH_*` variable, because they run with
an arbitrary project as their working directory
([ADR 0011](decisions/0011-claude-code-hook-logger.md)).

| File | Written by | Option | Contents |
|---|---|---|---|
| `~/.agentwatch/hooks.ndjson` | `agentwatch hook claude-code` | `--out` | One event per hook |
| `~/.agentwatch/hook-errors.ndjson` | `agentwatch hook claude-code` | `--errors` | Failures (warnings and errors) as JSON log lines |
| `~/.agentwatch/mcp.ndjson` | `agentwatch tap` | `--out` | MCP events from every tapped server |
| `~/.agentwatch/mcp-tools.sqlite` | `agentwatch tap` | `--state` | Table `tools`: `server`, `tool`, first and last description and definition hashes, first and last seen |

Files are created `0600` in a `0700` directory. Event logs only grow; rotate
or ship them (M3). To inspect the tool store:
`sqlite3 ~/.agentwatch/mcp-tools.sqlite 'select server, tool, first_seen from tools'`.
Deleting a row makes the next listing of that tool its new "first seen".

**Limits.** Every string in `tool.input` is cut to 4,096 characters; response
excerpts, prompts and tool descriptions to 2,048; JSON values keep at most 128
entries per object or list and 8 levels of nesting. A hook payload over 64 MiB
is refused (logged in the error file). mcp-tap parses lines up to 16 MiB;
longer ones are forwarded but not logged.

**Redaction** (`collector/agentwatch/redact.py`) applies to tool inputs and
responses, prompts, tool descriptions, server identity and mcp-tap's record of
the server command line. It runs before truncation and replaces each match with
`[REDACTED:<kind>]`:

| Kind | Pattern |
|---|---|
| `private_key` | A PEM `-----BEGIN ... PRIVATE KEY-----` block, to its END line or the end of the text |
| `aws_access_key_id` | `AKIA`, `ASIA`, `ABIA` or `ACCA` followed by 16 uppercase letters or digits |
| `aws_secret_access_key` | 40 base64 characters after `aws_secret_access_key` and `=` or `:` (case-insensitive) |
| `github_token` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` + 36 or more characters, or `github_pat_` + 22 or more |
| `anthropic_api_key` | `sk-ant-` + 20 or more characters |
| `openai_api_key` | `sk-`, `sk-proj-`, `sk-svcacct-` or `sk-admin-` + 20 or more characters |
| `slack_token` | `xoxa-`, `xoxb-`, `xoxp-`, `xoxo-`, `xoxs-`, `xoxr-` + 10 or more characters |

A token must start the text or follow a character that is not a letter or
digit, or follow a JSON escape such as `\n`. An AWS secret key without its
label, or any other unrecognised secret format, is not redacted: treat the logs
as sensitive.

## MCP config files

`--mcp-config auto` reads these per-user files when they exist, and
`--mcp-config PATH` adds any other file in the same formats
([ADR 0010](decisions/0010-mcp-config-and-snapshot-without-osquery.md)):

| File | Format |
|---|---|
| `~/.claude.json` | JSON: `mcpServers` and `projects.<path>.mcpServers` |
| `~/Library/Application Support/Claude/claude_desktop_config.json`, `~/.config/Claude/claude_desktop_config.json` | JSON: `mcpServers` |
| `~/.cursor/mcp.json`, `~/.gemini/settings.json`, project `.mcp.json` | JSON: `mcpServers` |
| `~/.codex/config.toml` | TOML: `[mcp_servers.<name>]` |

Each local server (`command` plus `args`) matches a process whose command
layer has the same command base name and exactly those arguments. Servers with
a `url` (remote) are skipped.

## `backlog/rules.yaml`

Top-level key `rules`: a non-empty list of rules. Unknown keys are rejected.

| Field | Type | Required | Allowed values / rule |
|---|---|---|---|
| `id` | string | yes | `AW-<PREFIX>-NNN`; prefix must match `category` (CA, EX, EXE, PE, DE, MCP, AG); unique |
| `title` | string | yes | 1 to 100 characters |
| `category` | enum | yes | `credential_access`, `exfiltration`, `execution`, `persistence`, `defense_evasion`, `mcp`, `agent_behavior` |
| `logsource` | enum | yes | `process_creation`, `file_event`, `network_connection`, `dns_query`, `agent_tool`, `mcp` |
| `kind` | enum | yes | `single_event`, `correlation`, `scheduled` |
| `level` | enum | yes | `low`, `medium`, `high`, `critical` |
| `logic` | string | yes | Plain-language detection logic |
| `data_sources` | list of enum | yes, non-empty | `eslogger`, `tetragon`, `claude_hooks`, `mcp_tap` |
| `attack` | list of string | yes, non-empty | ATT&CK IDs present in the catalogue |
| `atlas` | list of string | yes, non-empty | ATLAS IDs present in the catalogue |
| `owasp` | list of string | no (default empty) | `LLMnn:2026` or `ASInn:2026` IDs present in the catalogue |
| `deferred` | string | no | Why the rule is not implemented yet; `agentwatch rules validate` fails if an implemented rule keeps it, or an unimplemented rule lacks it |

## Detection rules (`rules/`, `.sigma-validation.yml`)

Rule files are Sigma YAML; the conventions `agentwatch rules validate`
enforces are in [development](development.md#adding-a-rule) and
[ADR 0018](decisions/0018-rule-test-harness-and-metadata.md). AgentWatch adds
one custom attribute:

| Attribute | Type | Effect |
|---|---|---|
| `tuning` | list of string | Tuning advice, shown on the rule's reference page |

`.sigma-validation.yml` configures `sigma check`: all validators except
`attacktag`, `d3_fendtag` and `namespace_tag`, and two per-rule
`escaped_wildcard` exclusions, each explained in the file.

The pySigma pipelines take no settings. The SQLite engine compares strings
case-insensitively, uses `@timestamp` as the correlation time field, and runs
correlations with the backend's runtime.

## Scheduled analytics (`agentwatch analytics run`)

| Setting | Default | Effect |
|---|---|---|
| `--window` | `1h` | Detection window |
| `--baseline` | `30d` | Baseline window before it |
| Page size | 1,000 events | `search_after` page when reading OpenSearch |
| Events per analytic run | 200,000 | Above this the run fails and asks for a shorter baseline |

Reading the lab uses the `admin` credentials and CA from `lab/.env` and
`lab/.state/certs` ([search lab settings](#search-lab-labenv)).

## `mappings/*.yaml` (catalogue files)

Every `*.yaml` file in the mappings directory is merged; a framework or
identifier defined twice is an error.

| Key | Type | Meaning |
|---|---|---|
| `sources.<framework>` | object | `name`, `version`, `url`, `as_of` (release date for MITRE, last-checked date for OWASP) |
| `entries.<id>.framework` | enum | `attack`, `atlas`, `owasp_llm`, `owasp_asi` |
| `entries.<id>.name` | string | Official name in the pinned release |
| `entries.<id>.url` | string | Optional; falls back to the source URL |
| `entries.<id>.tactics` | list | ATT&CK tactic short names |
| `entries.<id>.maturity` | string | ATLAS maturity (Feasible, Demonstrated, Realized) |

`mappings/techniques.yaml` is generated; do not edit it by hand.
`mappings/owasp.yaml` is maintained by hand.

## Search lab (`lab/.env`)

`agentwatch lab init` writes `lab/.env` (`0600`, git-ignored);
`lab/.env.example` documents it. Docker Compose and the `agentwatch lab`
commands read it; environment variables of the same name override it.

| Variable | Type | Default | Effect |
|---|---|---|---|
| `OPENSEARCH_ADMIN_PASSWORD` | secret | generated | `admin`: `lab setup`, `lab status`, Dashboards login |
| `OPENSEARCH_KIBANASERVER_PASSWORD` | secret | generated | `kibanaserver`: the Dashboards server's own login |
| `AGENTWATCH_WRITER_PASSWORD` | secret | generated | `agentwatch_writer`: Vector and `lab replay` (write-only) |
| `OPENSEARCH_URL` | URL | `https://localhost:9200` | Where the lab commands reach OpenSearch (verified with the lab CA) |
| `DASHBOARDS_URL` | URL | `http://localhost:5601` | Where `lab setup` reaches Dashboards (plain HTTP is allowed only to loopback) |

The passwords are copied into OpenSearch's security index on first start;
change them only together with `make lab-reset`.

`make` variables:

| Variable | Default | Effect |
|---|---|---|
| `AGENTWATCH_LOG_DIR` | `~/.agentwatch` | Directory Vector tails (`*.ndjson`, mounted read-only) |
| `LAB_DEMO_DIR` | `lab/.state/demo` | Where `make lab-demo` writes the collected sensor examples |
| `LAB_UID`, `LAB_GID` | `id -u`, `id -g` | User Vector runs as, so it can read your `0600` logs |

Generated state under `lab/.state/` (git-ignored, removed by `make lab-reset`):

| Path | Contents |
|---|---|
| `certs/root-ca.pem`, `root-ca-key.pem` | Lab CA (key `0600`, never mounted) |
| `certs/node.pem`, `node-key.pem` | OpenSearch certificate for `opensearch`, `localhost`, `127.0.0.1` |
| `security/internal_users.yml` | bcrypt hashes for the three users |
| `secrets/vector/agentwatch_writer_password` | Vector's secret file (`0600`) |
| `vector/` | Vector's file checkpoints |

## Attack lab (`agentwatch scenario`)

| Setting | Type | Default | Effect |
|---|---|---|---|
| `lab/scenarios/SNN_*.yaml` | YAML | S01 to S10 | The scenarios; fields are described in the [attack lab](attack-lab.md#scenario-files) |
| `lab/scenarios/coverage.json` | generated JSON | committed | The summary `scenario run --check` compares against |
| `AGENTWATCH_OLLAMA_URL` | URL | `http://127.0.0.1:11434` | Ollama server for `--llm ollama:<model>`, read inside the sandbox |
| `AGENTWATCH_LAB_SANDBOX` | `1` | set by the lab image | Together with `/etc/agentwatch-lab-sandbox`, lets the victim agent and the lab MCP servers run; never set it on your own machine |

Sandbox resources are fixed in `agentwatch.attack.runner.container_args`:
no capabilities, `no-new-privileges`, user `lab` (uid 10001), 1 GB of
memory, 512 processes, the internal network `agentwatch-attack-lab` on
`192.0.2.0/24`. A sandbox run is stopped after 300 s and a container after
600 s.

## Input limits

| Input | Limit | Why |
|---|---|---|
| Backlog and catalogue YAML | 5 MiB | Hand-written files; anything larger is a mistake or hostile |
| Upstream MITRE files (`mappings refresh`) | 256 MiB | The ATT&CK bundle is about 55 MB |
| Collector input line | `AGENTWATCH_MAX_LINE_CHARS` (1 Mi characters) | Read in bounded chunks; a longer line is skipped |
| MCP config files | 32 MiB | `~/.claude.json` grows with project history |
| Event files (`schema validate`, `lab replay`) | 256 MiB | |
| Vector input line | 1 MiB | Matches the collector's line limit |
| One `_bulk` request (`lab replay`) | 500 events or 5 MiB | |
| Lab API responses | 64 MiB, 60 s timeout | |
| Lineage | 65,536 processes, 64 parent hops, 8 command layers | Bounded memory and work per event |
| Rule file | 256 KiB | Hand-written YAML |
| Test log (`rules test`) | 1 MiB per file | Test logs are a few lines |
| Event file (`rules scan`, `analytics run FILE`) | 256 MiB per file | As for `lab replay` |
| Events per rule evaluation (SQLite engine) | 100,000 | In-memory table per evaluation |
| Seed file (`collect --seed`) | 5 MiB | A process list is a few hundred lines |
| strace lines held for a not-yet-known child | 10,000 | Released as roots when reached |
| Scenario file | 5 MiB, 200 tool calls | Hand-written YAML |
| Victim agent: tool output to the model | 16 Ki characters | Larger output is cut and marked |
| Victim agent: `Read` and `WebFetch` | 256 KiB | |
| MCP message (victim agent's client) | 1 MiB per line, 30 s per request | |
| Ollama response | 1 MiB, 300 s | |
| Lab attacker upload | 1 MiB read, then dropped | Only size and canary names are kept |
| Sandbox `run.json` | 4 MiB | |

YAML is always parsed with the safe loader, so tags such as
`!!python/object` are rejected.
