# AgentWatch

**Detection-as-code for the new insider threat: AI coding agents and MCP servers
running on developer endpoints.**

AI coding agents (Claude Code, Cursor, Copilot agent mode, Gemini CLI, Codex
CLI, Aider) and the Model Context Protocol (MCP) servers they load run with the
developer's full privileges. AgentWatch attributes endpoint and agent-native
telemetry to agent process trees and detects credential theft, exfiltration,
persistence and guardrail tampering with tested Sigma rules mapped to MITRE
ATT&CK, MITRE ATLAS and the OWASP LLM and Agentic Top 10 lists.

## Project status

| Milestone | Scope | Status |
|---|---|---|
| M0 | Setup and research: tooling, CI, threat model, rule backlog | Done ([report](milestones/M0.md)) |
| M1 | Telemetry collection and agent lineage | Done ([report](milestones/M1.md)) |
| M2 | Claude Code hooks and mcp-tap | Done ([report](milestones/M2.md)) |
| M3 | SIEM lab and pipeline | Done ([report](milestones/M3.md)) |
| M4 | Detection rules v1 and test harness | Done ([report](milestones/M4.md)) |
| M5 | Attack lab and scenarios | Done ([report](milestones/M5.md)) |
| M6 | False-positive tuning | Planned |
| M7 | Coverage, docs and publication | Planned |

## Where to start

- [Threat model](threat-model.md): assets, actors, trust boundaries, STRIDE
  and the research behind the rules.
- [Detection backlog](reference/backlog.md): all 35 planned rules with verified
  ATT&CK, ATLAS and OWASP mappings.
- [Installation](installation.md) and [usage](usage.md) for the `agentwatch`
  CLI, including live collection with `eslogger` and Tetragon.
- [Search lab](lab.md): OpenSearch, Dashboards and Vector in one command
  (`make lab-up`), with the "Agent activity overview" dashboard.
- [Detection rules](rules/index.md): every rule with its mapping, tests and
  tuning notes.
- [Attack lab](attack-lab.md): ten attack scenarios run in a sandbox, and the
  [coverage report](scenarios/coverage.md) of which detections fire.
- [Event schema](schema.md): the common event format every source is
  normalised into.
- [Development](development.md) for the quality gates and how to add a rule.
- [Architecture decisions](decisions/0001-record-architecture-decisions.md).
