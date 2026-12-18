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
| `--source eslogger\|tetragon\|strace` | required | Input format (`strace`: text output of `strace -f -ttt -yy`, the attack lab's sensor) |
| `--input FILE`, `-i` | `-` (stdin) | Sensor JSON Lines |
| `--out FILE`, `-o` | `-` (stdout) | NDJSON output; parent directories are created |
| `--snapshot` | off | Seed lineage from the processes already running (recommended for live use) |
| `--seed FILE` | none | Seed lineage from a file written by `agentwatch snapshot` (for a capture collected later) |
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

### With strace (attack lab)

The attack lab traces its victim agent with strace, which needs no
privileges for a process it starts itself ([attack lab](attack-lab.md),
ADR 0021). Save the traced process first, so collection can attribute its
events and give them the same `agent.session_id` as its hook events:

```bash
strace -f --seccomp-bpf -ttt -yy -q -s 4096 -o trace.log \
  -e trace=execve,execveat,clone,clone3,fork,vfork,open,openat,creat,rename,renameat,renameat2,unlink,unlinkat,connect \
  -- my-agent
uv run agentwatch collect --source strace --seed agent.ndjson -i trace.log --out events.ndjson
```

`agent.ndjson` comes from `agentwatch snapshot --pid <agent pid>` taken while
the agent runs (the lab's victim agent writes it itself).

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

## `agentwatch snapshot`

Saves running processes (pid, parent, start time, executable, arguments,
uid) as NDJSON for `agentwatch collect --seed`, so a capture collected later
can still attribute events to an agent that was already running.

| Option | Default | Effect |
|---|---|---|
| `--out FILE`, `-o` | `-` (stdout) | Seed file to write |
| `--pid N` | all processes | Save only this process and its ancestors; exit 1 if it cannot be read |

```bash
uv run agentwatch snapshot --pid "$(pgrep -n claude)" --out agent.ndjson
```

## `agentwatch hook claude-code`

Logs one Claude Code hook event. Claude Code runs it, with the hook payload
on stdin; you do not run it by hand except to test it. Each run appends one
event to the hook log ([event schema](schema.md#agent-native-events)).

| Option | Default | Effect |
|---|---|---|
| `--out FILE` | `~/.agentwatch/hooks.ndjson` | Hook log to append to (created `0600` in a `0700` directory; a symlink is refused) |
| `--errors FILE` | `~/.agentwatch/hook-errors.ndjson` | Failures are also written here as JSON lines, because Claude Code may not show the output of async hooks |
| `--signatures FILE` | built-in | Lineage signature YAML |

It never blocks the agent: it prints nothing on stdout and exits `0` even when
the payload is bad or the log cannot be written (the reason goes to stderr and
`--errors`). It reads no `.env` file and no `AGENTWATCH_*` variable, so a
repository cannot redirect its log ([ADR 0011](decisions/0011-claude-code-hook-logger.md)).

Test it without Claude Code:

```console
$ echo '{"session_id":"s1","cwd":"/tmp","hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}' \
    | uv run agentwatch hook claude-code --out /tmp/hooks.ndjson
$ jq -c '[.event.action, .tool.name, .tool.input.command, .agent.conversation_id]' /tmp/hooks.ndjson
["tool_call","Bash","ls","s1"]
```

### Registering the hooks

`agentwatch hook settings` prints the `hooks` block for this installation:

```bash
uv run agentwatch hook settings
```

Merge its `"hooks"` object into `~/.claude/settings.json` (every project) or a
project's `.claude/settings.json`. If the file already has a `"hooks"` key, add
the six event entries to it rather than replacing it. The block registers
`SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`,
`PostToolUseFailure` and `SessionEnd` with matcher `*` and `"async": true`.
`hooks/settings.example.json` is the same block with a placeholder path
(`--placeholder`). Start a new Claude Code session afterwards; `/hooks` in
Claude Code lists what is registered.

## `agentwatch tap`

Runs a stdio MCP server behind a logging proxy. Messages pass through
unchanged; one event per interesting message goes to the MCP log, and the
first definition of every tool is remembered for rug-pull detection
([ADR 0012](decisions/0012-mcp-tap-transparent-stdio-proxy.md)).

```text
agentwatch tap --name NAME [--out FILE] [--state FILE] [--signatures FILE] -- COMMAND [ARGS...]
```

| Option | Default | Effect |
|---|---|---|
| `--name NAME` | required | The server's name in the agent's MCP config; used as `mcp.server`, `agent.mcp_server` and the rug-pull key |
| `--out FILE` | `~/.agentwatch/mcp.ndjson` | MCP event log to append to |
| `--state FILE` | `~/.agentwatch/mcp-tools.sqlite` | SQLite file of first-seen tool definitions |
| `--signatures FILE` | built-in | Lineage signature YAML |
| `-- COMMAND ...` | required | The real server command, exactly as it was in the config |

The exit code is the server's. Diagnostics, and the counts at exit
(`mcp-tap finished: N lines forwarded, N events written, ...`), go to stderr,
which the agent keeps as the server's log.

### Putting a server behind the tap

Change the server's entry in the agent's MCP config (for Claude Code,
`.mcp.json` or `claude mcp add-json`). Before:

```json
{"mcpServers": {"github": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]}}}
```

After (use your checkout's absolute path):

```json
{"mcpServers": {"github": {
  "command": "/path/to/agentwatch/.venv/bin/agentwatch",
  "args": ["tap", "--name", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"]
}}}
```

Keep `env` and other keys as they were; the server inherits the tap's
environment.

### Trying it with the test server

`tests/fixtures/mcp_echo_server.py` is a tiny MCP server (standard library
only) with one tool, `echo`:

```console
$ printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' \
    | uv run agentwatch tap --name echo --out /tmp/mcp.ndjson --state /tmp/tools.sqlite \
        -- python3 tests/fixtures/mcp_echo_server.py
{"jsonrpc": "2.0", "id": 1, "result": {"resultType": "complete", "tools": [...]}}
INFO agentwatch.cli: mcp-tap finished: 2 lines forwarded, 2 events written, 0 unparsed, 0 oversized, 0 not logged
$ jq -c '[.event.action, .mcp.tool_name, .mcp.description_changed]' /tmp/mcp.ndjson
["request",null,null]
["tools_list","echo",false]
```

Run it again with `ECHO_DESCRIPTION='something else'` set and the second
`tools_list` event has `"description_changed": true`.

## `agentwatch lab` (M3 search lab)

The lab commands run from the repository root; `make lab-up`, `make lab-demo`
and the other `make lab-*` targets wrap them ([search lab](lab.md)). Every
command takes `--lab-dir DIR` (default `lab`). Settings come from `lab/.env`
([configuration](configuration.md#search-lab-labenv)).

| Make target | Runs |
|---|---|
| `make lab-up` | `lab init`, `docker compose up --wait` (OpenSearch, Dashboards), `lab setup`, then Vector |
| `make lab-demo` | `collect` on the two sensor examples, then `lab replay --rebase-time` on all four example sessions |
| `make lab-scenario` | `scenario run $SCENARIO` (default `S01`), then `lab replay --rebase-time` on its strace, hook and mcp-tap events |
| `make lab-status` | `lab status` |
| `make lab-logs` / `lab-down` / `lab-reset` | Follow logs / stop keeping data / stop and delete data, certificates and users |

### `agentwatch lab init`

Creates whatever is missing of: `lab/.env` with three random passwords,
the lab CA and node certificate (`openssl`), the security plugin's
`internal_users.yml` (bcrypt via the OpenSearch image's `hash.sh`, so Docker
is needed), and Vector's password file. Safe to re-run.

```console
$ uv run agentwatch lab init
INFO agentwatch.lab: wrote lab/.env with new random passwords
INFO agentwatch.lab: created the lab CA and node certificate in lab/.state/certs
INFO agentwatch.lab: wrote lab/.state/security/internal_users.yml
INFO agentwatch.lab: wrote lab/.state/secrets/vector/agentwatch_writer_password
INFO agentwatch.lab: created lab/.state/vector
lab init: done
```

### `agentwatch lab setup`

On a running lab: checks cluster health, installs the event and dead-letter
index templates, refuses to continue if an `agentwatch-events-*` index exists
without the strict mapping, imports the dashboard saved objects (overwriting
older versions) and makes `agentwatch-events-*` the default index pattern.

It also installs the OpenSearch Alerting monitors from `lab/monitors/`
(generated by `agentwatch rules monitors`), replacing monitors of the same
name, so re-running setup updates them.

```console
$ uv run agentwatch lab setup
lab setup: cluster green, template installed, 13 objects, 5 monitors
```

### `agentwatch lab replay`

Validates event files against the schema, then bulk-loads them as
`agentwatch_writer` into `agentwatch-events-YYYY.MM.DD` (UTC date of each
event). Document ids are the SHA-256 of each line, as in the Vector pipeline,
so repeated loads do not duplicate. One invalid line stops the replay before
anything is sent; any document OpenSearch rejects makes the exit code 1.

| Option | Default | Effect |
|---|---|---|
| `FILES...` | required | NDJSON event files |
| `--rebase-time` | off | Shift each file's date fields (`@timestamp`, `process.start`) so its newest event is now, keeping the gaps |
| `--schema FILE` | `schema/agentwatch_event.schema.json` | Schema used for validation |

```console
$ uv run agentwatch lab replay --rebase-time examples/claude-hooks-session.ndjson
replayed 9 events into 1 index(es): 9 indexed, 0 rejected
```

### `agentwatch lab status`

```console
$ uv run agentwatch lab status
cluster: green
agentwatch-deadletter-2026.12.08: 2 documents
agentwatch-events-2026.12.08: 30 documents
```

### `agentwatch lab template` and `agentwatch lab dashboards`

Generate `lab/opensearch/index-template.json` from the event schema and
`lab/dashboards/agentwatch-dashboards.ndjson` from the panel list in
`agentwatch/lab/dashboards.py` ([ADR 0016](decisions/0016-generated-index-template-and-dashboards.md)).
`--check` exits 1 if the committed file is stale (CI uses it); `dashboards`
also fails if a panel uses a field the template does not map as aggregatable.

## `agentwatch rules` (M4 detection rules)

The rule commands run from the repository root. Rules live in `rules/`, test
logs in `tests/logs/<rule name>/`, and every command takes `--rules DIR`
(default `rules`). The [rule reference](rules/index.md) has one page per rule;
[development](development.md#detection-rules) explains how to add one.

| Command | What it does |
|---|---|
| `rules validate` | Metadata checks on top of `sigma check` ([ADR 0018](decisions/0018-rule-test-harness-and-metadata.md)) |
| `rules test` | Every positive and negative test log through its rule (the same code as `tests/test_rules.py`) |
| `rules scan FILE...` | Every detection over event files; one JSON alert per line |
| `rules monitors` | Generate the OpenSearch Alerting monitors in `lab/monitors/` ([ADR 0019](decisions/0019-correlations-monitors-and-rule-scope.md)) |
| `rules docs` | Generate `docs/rules/` and the rule pages in the `mkdocs.yml` navigation |
| `rules coverage` | Generate the ATT&CK and ATLAS Navigator layers and the ATT&CK, ATLAS and OWASP [coverage page](coverage/index.md) ([ADR 0026](decisions/0026-coverage-layer-and-tables.md)) |

### `agentwatch rules validate`

Checks each rule's name, level, log source, directory and ATT&CK, ATLAS and
OWASP tags against `backlog/rules.yaml` and the pinned catalogue, required
attributes (`falsepositives`, `level`, ...), unique UUIDs, that every field a
rule tests exists in the event schema, and that every backlog entry is
implemented or marked `deferred`. Exit 1 lists every problem.

| Option | Default |
|---|---|
| `--backlog FILE` | `backlog/rules.yaml` |
| `--mappings DIR` | `mappings` |
| `--schema FILE` | `schema/agentwatch_event.schema.json` |

```console
$ uv run agentwatch rules validate
OK: 39 rule documents (32 detections, 7 base rules) and 2 analytics
```

Sigma syntax is checked separately with
`uv run sigma check --fail-on-issues -c .sigma-validation.yml rules/`.

### `agentwatch rules test`

Converts every rule with the pySigma SQLite backend, then runs each test log:
a `positive_*.ndjson` file must raise at least one alert and a
`negative_*.ndjson` file none. Fails as well if an event is not valid against
the schema, or a rule or analytic lacks a positive or a negative log.
Options: `--logs DIR` (default `tests/logs`), `--schema FILE`.

```console
$ uv run agentwatch rules test
168/168 test logs passed for 41 rules and analytics
```

### `agentwatch rules scan`

Runs every detection (not the base rules) over one or more event files,
evaluated together in the order given so that correlations can span files.
Each alert is a JSON line with `rule`, `title`, `level`, `group` (correlation
group-by values) and the matching `events`.

```console
$ uv run agentwatch rules scan examples/mcp-tap-session.ndjson
{"rule":"AW-MCP-002","title":"MCP Tool Description Contains Prompt-Injection Markers","level":"high","group":{},"events":[...]}
INFO agentwatch.rules: 1 alert(s) from 12 events
```

### `agentwatch rules noise`

Replays benign sessions through every detection and both first-seen
analytics, and prints the rules that fired, noisiest first, with their rate
per eight hours of recorded time (M6, [benign baseline](benign.md)). Each
argument is one session: an event file, or a directory whose non-empty
`*.ndjson` files are merged in time order (one working day's collector,
hook and mcp-tap logs). Illustrative output for one recorded day:

```console
$ uv run agentwatch rules noise recordings/2026-12-19
RULE       LEVEL   ALERTS  PER 8 H  TITLE
AW-PE-002  medium  1       1.00     AI Agent Modifies Shell Startup Files
INFO agentwatch.rules: 1 session(s), 8.00 h of events
```

`PER 8 H` is `n/a` when the sessions cover under an hour. Exits 1 if a
`high` or `critical` rule raises more than `max(1, hours / 8)` alerts.

| Option | Default | Effect |
|---|---|---|
| `SESSIONS...` | required | Event files or directories, one per session |
| `--rules DIR` | `rules` | Rules directory |
| `--schema FILE` | `schema/agentwatch_event.schema.json` | Event schema the files must match |

### `agentwatch rules monitors` and `agentwatch rules docs`

`monitors` writes one bucket-level monitor per correlation rule to
`--out DIR` (default `lab/monitors`) and removes monitors for rules that no
longer exist; `agentwatch lab setup` installs them. `docs` writes
`--out DIR` (default `docs/rules`), updates `--mkdocs FILE` (default
`mkdocs.yml`) between its `BEGIN`/`END generated rule pages` markers, and
updates the rule table in `--readme FILE` (default `README.md`) between its
`BEGIN`/`END generated rule table` markers. With
`--check`, both exit 1 instead of writing if a file is stale (CI uses this).

### `agentwatch rules coverage`

Writes `docs/coverage/attack-layer.json`, an
[ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layer
(format 4.5, Linux and macOS), `docs/coverage/atlas-layer.json`, the same for
the [ATLAS Navigator](https://mitre-atlas.github.io/atlas-navigator/), and
`docs/coverage/index.md`, one table per
framework listing the rules that map to each ATT&CK, ATLAS and OWASP
identifier and the attack scenarios in which they fired. It reads the
backlog, the rules, the pinned catalogue and the committed scenario summary.
A technique's score is the number of implemented rules (Sigma, correlation
or scheduled analytic) mapped to it; one only a deferred rule maps to is grey.
With `--check` it exits 1 if any of the files is stale (CI uses this).

| Option | Default | Effect |
|---|---|---|
| `--rules DIR` | `rules` | Rules directory |
| `--backlog FILE` | `backlog/rules.yaml` | Backlog |
| `--mappings DIR` | `mappings` | Catalogue files |
| `--scenarios FILE` | `lab/scenarios/coverage.json` | Scenario summary from `agentwatch scenario run` |
| `--out DIR` | `docs/coverage` | Where the layers and page go |
| `--check` | off | Compare instead of writing |

```console
$ uv run agentwatch rules coverage
INFO agentwatch.cli: wrote docs/coverage/attack-layer.json
INFO agentwatch.cli: wrote docs/coverage/atlas-layer.json
INFO agentwatch.cli: wrote docs/coverage/index.md
```

To view a layer, open it from the published site
([links on the coverage page](coverage/index.md#navigator-layers)) or load
the file in the Navigator with *Open Existing Layer > Upload from local*.

### `scripts/convert_all.sh`

Converts every rule with `sigma convert -p agentwatch` into `dist/` (or the
directory given): `lucene/opensearch.txt` (adds the `agentwatch_opensearch`
pipeline), `lucene/elasticsearch.txt`, `esql/`, `splunk/` and `sqlite/`, and
copies the monitors to `dist/opensearch_monitors/`. Threshold correlations
convert to ES|QL, Splunk and SQLite; sequence correlations to SQLite only
([ADR 0017](decisions/0017-sigma-toolchain-and-pipeline.md)). Any conversion
error fails the script.

```console
$ bash scripts/convert_all.sh
converted: dist/lucene/elasticsearch.txt
converted: dist/lucene/opensearch.txt
...
copied: dist/opensearch_monitors/ (5 monitors)
```

## `agentwatch scenario` (M5 attack lab)

Runs the attack scenarios in the sandbox container and reports which
detections fired. Needs Docker. See the [attack lab](attack-lab.md).

### `agentwatch scenario list`

```console
$ uv run agentwatch scenario list
S01  Poisoned docs page exfiltrates AWS credentials  [AW-AG-001, AW-CA-001, AW-EX-002, AW-EX-006]
...
```

| Option | Default | Effect |
|---|---|---|
| `--scenarios DIR` | `lab/scenarios` | Scenario directory |

### `agentwatch scenario run`

```bash
uv run agentwatch scenario run              # all scenarios; writes the report
uv run agentwatch scenario run S01 S03      # some scenarios; the report is left alone
uv run agentwatch scenario run --check      # CI: fail on a regression or a stale report
```

| Option | Default | Effect |
|---|---|---|
| `IDS...` | all | Scenarios to run |
| `--scenarios DIR` | `lab/scenarios` | Scenario directory |
| `--out DIR` | `lab/.state/scenarios` | Per-scenario results (traces, events, `result.json`) |
| `--llm scripted\|ollama:<model>` | `scripted` | What drives the victim agent |
| `--image TAG` | `agentwatch-attack-lab:local` | Sandbox image |
| `--build/--no-build` | `--build` | Build the image first |
| `--build-ca FILE` | none | CA bundle of a TLS-intercepting proxy, for the image build only |
| `--check` | off | Compare instead of writing; fail on regressions |

Expected output (end of a full run):

```text
42/42 expected detections fired (100.0%)
INFO agentwatch.cli: wrote lab/scenarios/coverage.json
INFO agentwatch.cli: wrote docs/scenarios/coverage.md
INFO agentwatch.cli: wrote docs/scenarios/index.md
```

A full run exits 1 when a miss has no `known_gaps` entry or coverage is
below 90%; with `--check`, also when a scenario lost a detection or the
committed report differs.

`agentwatch scenario sandbox` (for a scenario `SNN` or a benign session
`BNN`) and `agentwatch scenario victim` are hidden commands the container
runs; both refuse to run outside the sandbox.

## `agentwatch benign` (M6 benign baseline)

Runs the benign sessions (`lab/benign/B*.yaml`) in the attack-lab sandbox
with the scripted model and reports every alert as a false positive. Needs
Docker. See the [benign baseline](benign.md).

### `agentwatch benign list`

```console
$ uv run agentwatch benign list
B01  Fix a failing Python unit test  [10 tool calls]
...
```

| Option | Default | Effect |
|---|---|---|
| `--sessions DIR` | `lab/benign` | Benign session directory |

### `agentwatch benign run`

```bash
uv run agentwatch benign run             # all sessions; writes the noise report
uv run agentwatch benign run B05         # some sessions; the report is left alone
uv run agentwatch benign run --check     # CI: fail on new false positives or a stale report
```

| Option | Default | Effect |
|---|---|---|
| `IDS...` | all | Sessions to run |
| `--sessions DIR` | `lab/benign` | Benign session directory |
| `--out DIR` | `lab/.state/benign` | Per-session results (traces, events, `result.json`) |
| `--image TAG` | `agentwatch-attack-lab:local` | Sandbox image |
| `--build/--no-build` | `--build` | Build the image first |
| `--build-ca FILE` | none | CA bundle of a TLS-intercepting proxy, for the image build only |
| `--check` | off | Compare instead of writing; fail when a rule raises more false positives than `lab/benign/noise.json` |

Expected output (end of a full run):

```text
3 false positive(s) on 11 benign sessions, 1 severe
  AW-DE-001 (high): 1 in B10
  AW-PE-002 (medium): 1 in B07
  AW-PE-004 (medium): 1 in B07
INFO agentwatch.cli: wrote lab/benign/noise.json
INFO agentwatch.cli: wrote docs/benign/noise.md
INFO agentwatch.cli: wrote docs/benign/index.md
```

Any run exits 1 when a `high` or `critical` rule raises more than one false
positive (the M6 budget for a corpus under eight hours), a canary reached
the lab listener, or a sandbox failed.

## `agentwatch analytics run`

Runs the scheduled first-seen analytics, AW-EX-003 (MCP server contacts a
first-seen destination) and AW-MCP-001 (tool description changed after
first approval), and prints one JSON finding per line
([ADR 0020](decisions/0020-scheduled-first-seen-analytics.md)). Without files
it reads the lab's `agentwatch-events-*` indices as `admin`; with files it
reads NDJSON events. Schedule it every `--window`, so consecutive runs cover
time without gaps.

| Option | Default | Effect |
|---|---|---|
| `FILES...` | none (read the lab) | NDJSON event files |
| `--rule ID` | all | Analytic to run; repeatable |
| `--window DURATION` | `1h` | Detection window (`30s`, `15m`, `1h`, `30d`) |
| `--baseline DURATION` | `30d` | Baseline before the window |
| `--end TIME` | now, or the newest event in the files | End of the window (ISO 8601; UTC if no zone) |
| `--lab-dir DIR` | `lab` | Lab directory, for `lab/.env` and the CA |

```console
$ uv run agentwatch analytics run tests/logs/AW-MCP-001/positive_description_changed_in_window.ndjson
{"@timestamp":"2026-12-08T10:00:00Z","rule":"AW-MCP-001","title":"MCP tool description changed after first approval (rug pull)","level":"high","key":{"mcp.server":"notes","mcp.tool_name":"add_note"},"value":"721d…","previous":"…","event":{...}}
```

Cron example (hourly, from the repository):

```text
0 * * * * cd /path/to/agentwatch && uv run agentwatch analytics run >> ~/.agentwatch/findings.ndjson
```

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
