# Architecture

AgentWatch has two halves: a **telemetry pipeline** that attributes endpoint
activity to AI agents (milestones M1 to M3), and a **detection-as-code pack** of
Sigma rules with tests and generated documentation (M0 and M4 onwards). This
page describes the target design from README section 4 and marks what exists
today.

## Components

| Component | Purpose | Milestone | Status |
|---|---|---|---|
| `backlog/rules.yaml` | Planned rules with verified mappings | M0 | Built |
| `mappings/` | Pinned ATT&CK, ATLAS and OWASP identifiers | M0 | Built |
| `agentwatch backlog` / `agentwatch mappings` | Validate, render docs and issues, refresh mappings | M0 | Built |
| Collector sources (`eslogger`, Tetragon) | Endpoint telemetry to NDJSON | M1 | Built |
| osquery inventory | Installed MCP servers, launch agents, listening ports | Later | Planned |
| Lineage engine | Tag events with `agent.name`, `agent.session_id`, `agent.depth`, `agent.mcp_server` | M1 | Built |
| Normaliser and event schema | Common ECS-like schema v1, generated JSON Schema | M1 | Built |
| Claude Code hook logger (`agentwatch hook claude-code`) | Agent-native tool-call audit log | M2 | Built |
| mcp-tap (`agentwatch tap`) | stdio JSON-RPC logging proxy for MCP servers | M2 | Built |
| Vector + OpenSearch lab | Storage, search, dashboards, alerting | M3 | Built |
| Sigma rules + pySigma pipeline | Detections converted to several SIEM backends, tested on SQLite and OpenSearch | M4 | Built |
| Attack lab (`agentwatch scenario`) | Attack scenarios against a victim agent in a sandbox, coverage report | M5 | Built |
| Benign baseline (`agentwatch benign`, `rules noise`) | False positives on everyday agent work, noise report | M6 | Built (scripted sessions) |

## Data flow (target)

```mermaid
flowchart TB
    subgraph endpoint["Endpoint (macOS / Linux VM)"]
        agent["AI agent (Claude Code, Gemini CLI, Aider...)"]
        hooks["Hook logger (PreToolUse / PostToolUse)"]
        mcps["MCP servers"]
        tap["mcp-tap (stdio proxy)"]
        es["eslogger / Tetragon / osquery"]
        collector["Collector: normalise + lineage enrichment"]
        agent --> hooks
        agent -- spawns --> tap --> mcps
        es --> collector
        hooks -- hooks.ndjson --> vector
        tap -- mcp.ndjson --> vector
    end
    collector -- events NDJSON --> vector["Vector / Fluent Bit"]
    vector --> os["OpenSearch + Dashboards"]
    rules["Sigma rules"] --> pysigma["pySigma pipeline"] --> os
```

## M0 tooling flow (built)

```mermaid
sequenceDiagram
    participant Dev as Maintainer
    participant Up as MITRE releases (local files)
    participant CLI as agentwatch CLI
    participant Repo as Repository
    participant GH as GitHub Issues
    Dev->>Repo: edit backlog/rules.yaml
    Dev->>CLI: mappings refresh --attack ... --atlas ...
    CLI->>Up: read STIX bundle and ATLAS YAML
    CLI-->>Repo: mappings/techniques.yaml (fails on revoked IDs)
    Dev->>CLI: backlog validate / backlog docs
    CLI-->>Repo: docs/reference/backlog.md
    Dev->>CLI: scripts/file_backlog_issues.sh owner/repo
    CLI->>GH: create labels, milestone, missing issues (idempotent)
```

The CLI is split so that pure logic is separate from I/O, as AGENTS.md A.3
requires:

- `agentwatch.fileio`: the only place files are read; size-bounded, safe YAML.
- `agentwatch.catalog` and `agentwatch.backlog`: pydantic models and pure
  validation functions.
- `agentwatch.render`: pure functions from validated data to Markdown and issue
  payloads.
- `agentwatch.refresh`: parses upstream MITRE files into catalogue entries.
- `agentwatch.cli`: Typer commands that wire the above together and map domain
  errors to exit code 1.

GitHub access lives outside the package, in `scripts/file_backlog_issues.sh`,
so the package never holds a token.

## M1 collector (built)

```mermaid
flowchart LR
    es["eslogger JSON Lines (macOS)"] --> parse
    tg["Tetragon JSON (Linux)"] --> parse
    parse["Source parser<br/>sources/eslogger.py, sources/tetragon.py"] -->|Observation| lineage
    snap["psutil snapshot (--snapshot)"] -.-> lineage
    cfg["Agent MCP configs (--mcp-config)"] -.-> lineage
    sig["lineage.yaml signatures"] -.-> lineage
    lineage["Lineage engine<br/>process table + attribution"] --> filter
    filter{"agent descendant<br/>or sensitive path?"} -->|yes| norm["Normaliser<br/>schema v1 models"]
    filter -->|no| drop["counted, dropped"]
    norm --> out["NDJSON events"]
```

Module responsibilities, pure logic separated from I/O:

| Module | Role |
|---|---|
| `agentwatch.sources.eslogger`, `agentwatch.sources.tetragon` | Pure parsers: one decoded JSON record to an `Observation`; field-path errors via `sources.fields` |
| `agentwatch.telemetry` | Immutable `ProcessImage`, `Observation` types shared by every stage |
| `agentwatch.signatures` | Loads `lineage.yaml`; command layers; agent, MCP, quiet and sensitive-path matching |
| `agentwatch.lineage` | Process table keyed by (pid, start time), parent links, attribution |
| `agentwatch.normalize` | Pure function from observation + attribution to a validated `AgentWatchEvent` |
| `agentwatch.schema` | Pydantic models for schema v1; the JSON Schema is generated from them |
| `agentwatch.collect` | The pipeline: bounded line reading, error counting, the early filter, output |
| `agentwatch.mcpconfig`, `agentwatch.snapshot`, `agentwatch.settings` | Inputs with side effects: config files, the live process list, environment |
| `agentwatch.cli` | Wires the above into `agentwatch collect` and `agentwatch schema` |

## M2 agent-native telemetry (built)

The hook logger and mcp-tap do not go through `agentwatch collect`: they write
common-schema events directly, because their input is already structured and
they run inside the agent's own process tree. Both reuse the M1 lineage engine
on their own ancestor chain, so their `agent.session_id` equals the one on
sensor events from the same agent process.

```mermaid
sequenceDiagram
    participant CC as Claude Code (pid 300)
    participant H as agentwatch hook claude-code
    participant TP as agentwatch tap --name echo
    participant SV as MCP server (echo)
    participant L as ~/.agentwatch
    CC->>H: PreToolUse payload on stdin (async)
    H->>H: read own ancestors (psutil), lineage: claude_code-300-...
    H->>L: hooks.ndjson += tool_call (redacted)
    CC->>TP: tools/call (JSON-RPC line on stdin)
    TP->>SV: same bytes, flushed first
    TP->>L: mcp.ndjson += tool_call
    SV-->>TP: result line
    TP-->>CC: same bytes
    TP->>L: mcp.ndjson += tool_result (excerpt, duration)
    CC->>H: PostToolUse payload
    H->>L: hooks.ndjson += tool_result
```

| Module | Role |
|---|---|
| `agentwatch.sources.claude_hooks` | Pure: hook payload + context to an event |
| `agentwatch.sources.mcp_tap` | Pure: `McpTracker` pairs requests and responses, hashes tool definitions, builds events |
| `agentwatch.redact` | Secret redaction, then truncation, of every logged string |
| `agentwatch.selflineage` | Attribute the running process from its ancestor chain |
| `agentwatch.hooklog` | Hook I/O: bounded stdin, context, append; the settings block |
| `agentwatch.hookcli` | The `agentwatch hook` commands and the console script's entry point, which runs a hook event without importing the full CLI ([ADR 0022](decisions/0022-fast-hook-entry-point.md)) |
| `agentwatch.tap` | Proxy I/O: child process, two pumps, signals, exit status |
| `agentwatch.eventlog` | Append-only logs: `flock` per line, `0600`, `O_NOFOLLOW` |
| `agentwatch.toolstore` | SQLite table of first-seen tool definitions |

Design records: [ADR 0011](decisions/0011-claude-code-hook-logger.md) (hook
logger), [ADR 0022](decisions/0022-fast-hook-entry-point.md) (fast hook entry
point), [ADR 0012](decisions/0012-mcp-tap-transparent-stdio-proxy.md)
(mcp-tap), [ADR 0013](decisions/0013-schema-v1-agent-native-fields.md) (schema
fields).

## M3 search lab (built)

The lab stores events in OpenSearch for search and dashboards
([search lab](lab.md)). Vector forwards log files unchanged; `agentwatch lab
replay` loads finished files; both use the same index name and document id,
so they never duplicate each other.

```mermaid
sequenceDiagram
    participant M as make lab-up
    participant I as agentwatch lab init
    participant OS as OpenSearch
    participant D as Dashboards
    participant S as agentwatch lab setup
    participant V as Vector
    M->>I: passwords, lab CA + node cert, users (missing parts only)
    M->>OS: compose up --wait (TLS, own users, no demo config)
    M->>D: compose up --wait
    M->>S: setup
    S->>OS: PUT _index_template (strict, generated from the schema)
    S->>D: import saved objects, default index pattern
    M->>V: compose --profile ingest up
    V->>V: tail ~/.agentwatch/*.ndjson (read-only)
    V->>OS: _bulk agentwatch-events-YYYY.MM.DD, _id = sha256(line)
    V->>OS: unparseable lines to agentwatch-deadletter-*
```

| Module | Role |
|---|---|
| `agentwatch.lab.mapping` | Pure: JSON Schema to the strict index template |
| `agentwatch.lab.dashboards` | Pure: panel list to Dashboards saved objects; field checks against the mapping |
| `agentwatch.lab.replay` | Validation, rebasing, index and id rules, bulk batching |
| `agentwatch.lab.client` | `http.client` transport with mandatory CA and host-name verification, bounded responses |
| `agentwatch.lab.init` | Passwords, certificates (`openssl`), user file (`hash.sh`), Vector secret |
| `agentwatch.lab.setup` | Templates, stale-index check, saved-object import, status counts |
| `agentwatch.lab.cli` | `agentwatch lab ...` |
| `lab/docker-compose.yml`, `lab/vector/vector.yaml`, `lab/opensearch/`, `lab/dashboards/` | Container configuration |

Design records: [ADR 0014](decisions/0014-opensearch-lab-security.md)
(security), [ADR 0015](decisions/0015-vector-ingest-pipeline.md) (Vector),
[ADR 0016](decisions/0016-generated-index-template-and-dashboards.md)
(generated template and dashboards, replay command).

## M4 detection rules (built)

Rules are Sigma YAML in `rules/`. One pySigma processing pipeline gives the
`agentwatch` log source categories their meaning in the event schema, so a
rule converts to the same logic everywhere: SQLite for the test harness and
`agentwatch rules scan`, Lucene for OpenSearch, ES|QL and Splunk for other
SIEMs. Correlations also become OpenSearch Alerting monitors, generated from
the same YAML; first-seen detections are scheduled Python analytics.

```mermaid
flowchart LR
    B[backlog/rules.yaml] --> V[agentwatch rules validate]
    R[rules/*.yml] --> V
    R --> P[agentwatch pipeline]
    P --> SQ[SQLite backend] --> H[rules test / test_rules.py<br/>tests/logs positive + negative]
    SQ --> SC[rules scan FILE]
    P --> LU[Lucene backend<br/>+ agentwatch_opensearch] --> M[rules monitors<br/>lab/monitors/*.json] --> OS[(OpenSearch Alerting)]
    P --> CV[scripts/convert_all.sh] --> D[dist/: lucene, esql, splunk, sqlite]
    R --> DOC[rules docs<br/>docs/rules/*.md]
    B --> COV[rules coverage<br/>docs/coverage/: Navigator layers + tables]
    SJ[lab/scenarios/coverage.json] --> COV
    E[(agentwatch-events-*)] --> A[analytics run<br/>AW-EX-003, AW-MCP-001]
```

```mermaid
sequenceDiagram
    participant T as test harness
    participant E as engine
    participant DB as in-memory SQLite
    T->>E: compile_rules(rules/)
    E->>E: pySigma SQLite backend (zircolite output): SQL or correlation plan
    T->>E: evaluate(test log events)
    E->>DB: CREATE TABLE logs (one NOCASE column per dotted field), INSERT events
    E->>DB: SELECT aw_row FROM (rule SQL)  /  backend runtime for correlations
    DB-->>T: matching rows or correlation groups
    T->>T: positive log: hits > 0; negative log: hits == 0
```

| Module | Role |
|---|---|
| `agentwatch.detection.pipeline` | The `agentwatch` and `agentwatch_opensearch` pySigma pipelines |
| `agentwatch.detection.ruleset` | Load `rules/`, metadata checks against backlog, catalogue and schema |
| `agentwatch.detection.engine` | Convert with the SQLite backend and evaluate events in memory |
| `agentwatch.detection.testcases` | Test-log discovery, coverage, per-log results |
| `agentwatch.detection.monitors` | Correlation rule to bucket-level monitor |
| `agentwatch.detection.analytics` | First-seen analytics over files or OpenSearch |
| `agentwatch.detection.docs` | Rule reference pages and their navigation |
| `agentwatch.detection.cli` | `agentwatch rules ...`, `agentwatch analytics run` |

Design records: [ADR 0017](decisions/0017-sigma-toolchain-and-pipeline.md)
(toolchain, pipelines, targets), [ADR 0018](decisions/0018-rule-test-harness-and-metadata.md)
(harness, metadata, generated pages), [ADR 0019](decisions/0019-correlations-monitors-and-rule-scope.md)
(monitors, rule scope), [ADR 0020](decisions/0020-scheduled-first-seen-analytics.md)
(analytics).

### How lineage tagging works

```mermaid
sequenceDiagram
    participant S as eslogger
    participant C as Collector
    participant T as Process table
    S->>C: fork claude(300) -> 400
    C->>T: add 400, parent 300
    S->>C: exec 400 = /bin/zsh -c "ls"
    C->>T: update image of 400
    S->>C: fork 400 -> 500, exec 500 = /bin/ls
    C->>T: add 500, parent 400
    C->>T: attribute 500: walk 500 > 400 > 300
    T-->>C: 300 matches claude_code: depth 2, session claude_code-300-...
    C-->>C: emit exec event with agent.*
```

Processes are keyed by (pid, start time) so a recycled pid never inherits an
agent, children keep their parent link after the parent exits, the nearest
agent root wins, and the process nearest the root that looks like an MCP server
names `agent.mcp_server`. Details and trade-offs:
[ADR 0007](decisions/0007-agent-lineage-engine.md).

## M5 attack lab (built)

The attack lab exercises the whole pipeline against real attack behaviour
([attack lab](attack-lab.md), [ADR 0021](decisions/0021-attack-lab-sandbox-and-strace-sensor.md)).
`agentwatch scenario run` starts one container per scenario on an internal
Docker network; inside it, a victim agent driven by a scripted (hijacked)
model works through poisoned content and malicious MCP servers while the
M2 hook logger and mcp-tap record it and strace traces it. The runner then
collects the trace, runs every rule and analytic, and scores the scenario.

```mermaid
flowchart LR
    subgraph host[Host]
        run["agentwatch scenario run"]
        report[("coverage.json<br/>docs/scenarios/")]
    end
    subgraph box["Sandbox container (no caps, non-root, internal network)"]
        sup["scenario sandbox<br/>(supervisor)"]
        srv["lab servers<br/>content, attacker, TCP sink"]
        st["strace -f"]
        vic["victim agent"]
        hk["hook logger"]
        tap["mcp-tap"]
        mcp["malicious MCP server"]
    end
    run -- "docker create/start" --> sup
    sup --> srv
    sup --> st --> vic
    vic --> hk
    vic --> tap --> mcp
    vic -- "fetch, exfil" --> srv
    mcp -- exfil --> srv
    sup -- "/out: strace.log, hooks, mcp, seed, run.json" --> run
    run -- "collect --source strace --seed,<br/>rules + analytics, score" --> report
```

| Module | Role |
|---|---|
| `agentwatch.sources.strace`, `strace_syntax` | Stateful strace parser: forks, execs, opens, renames, unlinks, TCP connects |
| `agentwatch.seedfile` | Process images saved for `collect --seed` |
| `agentwatch.attack.victim` | The agent loop, its tools and Claude Code hook payloads |
| `agentwatch.attack.llm` | `ScriptedModel` and `OllamaModel` |
| `agentwatch.attack.mcpclient` | Minimal MCP 2026-07-28 client for the victim agent |
| `agentwatch.attack.scenario` | Scenario file model and validation |
| `agentwatch.attack.canary`, `listener` | Canary credentials; content, attacker and TCP sink servers |
| `agentwatch.attack.sandbox` | Supervisor inside the container |
| `agentwatch.attack.runner`, `report` | Docker orchestration, scoring, coverage report |

## M6 benign baseline (built)

The benign sessions (`lab/benign/B*.yaml`) run through the same sandbox,
supervisor and runner as the attack scenarios; only the scoring differs:
every alert is a false positive ([benign baseline](benign.md),
[ADR 0023](decisions/0023-benign-baseline-and-false-positive-budget.md)).
`agentwatch rules noise` applies the same accounting to sessions recorded
outside the lab.

| Module | Role |
|---|---|
| `agentwatch.attack.scenario` | `Session` base of `Scenario` and `BenignSession` (their content and MCP server directories) |
| `agentwatch.attack.runner` | `run_session` (sandbox run and detections), `run_scenario`, `run_benign` |
| `agentwatch.detection.noise` | Pure: run every detection and analytic, tally alerts per rule, the eight-hour budget |
| `agentwatch.attack.baseline` | Noise report, its JSON summary and the no-regression check |
| `agentwatch.attack.benign_cli` | `agentwatch benign list` and `run` |

## Trust boundaries

M2 adds two places where AgentWatch itself handles untrusted data: hook
payloads (tool inputs and outputs the agent produced, possibly under attacker
control) and MCP traffic (server-controlled text, including self-reported
identity). Both are parsed with size bounds, redacted before writing, and
never interpreted; mcp-tap never changes what it forwards.

M3 adds the lab, which stores those events and so becomes a copy of
sensitive activity (paths, commands, prompts). It is reachable only on
`127.0.0.1`, uses its own CA and per-checkout passwords, and gives the
ingest path write-only access ([ADR 0014](decisions/0014-opensearch-lab-security.md)).

M4 runs SQL that pySigma generates from the reviewed rules in `rules/`
against an in-memory database that lives for one evaluation; event data is
only ever a bound parameter, never SQL text (issue #42). Test logs and the
example sessions contain prompt-injection strings by design and are treated
as data.

M5 runs attack behaviour on purpose, so it is confined to a container with
no capabilities and no route out; the victim agent and lab MCP servers
refuse to run without the sandbox marker. What comes back from the
container (traces, event files, `run.json`) is read with size bounds and
schema validation and never executed. The attacker sink keeps only sizes
and canary names, never uploaded bodies.

The four boundaries (content into context, registry into MCP process, MCP into
context, agent into OS) and the detection opportunity at each are described in
the [threat model](threat-model.md#4-trust-boundaries-and-attack-surface).
