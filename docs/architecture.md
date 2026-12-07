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
| Vector + OpenSearch lab | Storage, search, dashboards, alerting | M3 | Planned |
| Sigma rules + pySigma pipeline | Detections converted to several SIEM backends | M4 | Planned |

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
| `agentwatch.tap` | Proxy I/O: child process, two pumps, signals, exit status |
| `agentwatch.eventlog` | Append-only logs: `flock` per line, `0600`, `O_NOFOLLOW` |
| `agentwatch.toolstore` | SQLite table of first-seen tool definitions |

Design records: [ADR 0011](decisions/0011-claude-code-hook-logger.md) (hook
logger), [ADR 0012](decisions/0012-mcp-tap-transparent-stdio-proxy.md)
(mcp-tap), [ADR 0013](decisions/0013-schema-v1-agent-native-fields.md) (schema
fields).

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

## Trust boundaries

M2 adds two places where AgentWatch itself handles untrusted data: hook
payloads (tool inputs and outputs the agent produced, possibly under attacker
control) and MCP traffic (server-controlled text, including self-reported
identity). Both are parsed with size bounds, redacted before writing, and
never interpreted; mcp-tap never changes what it forwards.

The four boundaries (content into context, registry into MCP process, MCP into
context, agent into OS) and the detection opportunity at each are described in
the [threat model](threat-model.md#4-trust-boundaries-and-attack-surface).
