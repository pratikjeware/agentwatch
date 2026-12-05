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
| Collector sources (`eslogger`, Tetragon, osquery) | Endpoint telemetry to NDJSON | M1 | Planned |
| Lineage engine | Tag events with `agent.name`, `agent.session_id`, `agent.depth` | M1 | Planned |
| Claude Code hook logger | Agent-native tool-call audit log | M2 | Planned |
| mcp-tap | stdio JSON-RPC logging proxy for MCP servers | M2 | Planned |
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
        hooks --> collector
        tap --> collector
    end
    collector -- NDJSON --> vector["Vector / Fluent Bit"]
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

## Agent lineage (M1 design)

Every event is enriched with `agent.name`, `agent.session_id` and `agent.depth`
by walking the process tree (pid to ppid) to a known agent root process or an
MCP server spawned by one. Processes are keyed by (pid, start time) to survive
PID reuse. Agent root signatures live in YAML so new agent versions need no code
change.

## Trust boundaries

The four boundaries (content into context, registry into MCP process, MCP into
context, agent into OS) and the detection opportunity at each are described in
the [threat model](threat-model.md#4-trust-boundaries-and-attack-surface).
