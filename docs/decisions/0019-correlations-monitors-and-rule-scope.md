# 0019. Correlations as Sigma rules plus generated OpenSearch monitors; M4 rule scope

- **Status:** accepted
- **Date:** 2026-12-08

## Context

README M4 asks for the correlation rules AW-EX-006 and AW-AG-001 "as Sigma
correlation plus OpenSearch Alerting bucket-level monitors". No pySigma
backend emits Alerting monitors, and the Lucene backend does not convert
`temporal_ordered` correlations at all. Writing each monitor by hand would
give two definitions of every correlation that drift apart.

While writing the rules, some backlog entries (README Section 8) turned out
to need telemetry or logic that no source or backend provides yet.

## Decision

### Monitors

1. **Monitors are generated** from the Sigma correlation rules by
   `agentwatch rules monitors` (`agentwatch.detection.monitors`) into
   `lab/monitors/<rule>.json`. CI runs it with `--check`, and
   `agentwatch lab setup` installs them, matching existing monitors by name
   so that re-running setup updates them in place.
2. **Shape.** One bucket-level monitor per correlation, run every minute.
   The search selects events from the base rules (each converted to a
   Lucene `query_string` with the `agentwatch` and `agentwatch_opensearch`
   pipelines, ADR 0017) in the last *timespan + 60 s*, groups them with a
   composite aggregation over the `group-by` fields (500 buckets per run),
   and the trigger's bucket selector tests:
   - `event_count`: the bucket's `_count`;
   - `value_count`: a `cardinality` sub-aggregation on the condition field;
   - `temporal` / `temporal_ordered`: one `filter` sub-aggregation per base
     rule with `min`/`max` of `@timestamp`; every rule must have hits, and
     for `temporal_ordered` (two rules) the first rule's earliest hit must
     precede the second rule's latest hit.
3. **Approximations, accepted for M4.** The extra 60 s of lookback means a
   sequence up to one run interval longer than its timespan can fire; the
   ordered test compares the earliest first-step event with the latest
   second-step event, which is the Sigma semantics only when the group has
   one occurrence of each step; groups beyond 500 per run are not
   evaluated. The SQLite harness checks the exact Sigma semantics; the lab
   end-to-end test checks that every monitor fires on its positive logs and
   stays silent on its negative logs.
4. **More correlations than the README listed.** AW-CA-005
   (`temporal_ordered`), AW-AG-004 (`event_count`) and AW-MCP-003
   (`value_count`) are Sigma correlations too. The backlog marked AW-AG-004
   and AW-MCP-003 as scheduled; a Sigma threshold correlation is simpler,
   converts to ES|QL and Splunk, and gets a monitor for free, so their kind
   is now `correlation`.

### Rule scope changes in the backlog

| Rule | Change | Why |
|---|---|---|
| AW-EX-001 | Log source `process_creation` (command line names the service) instead of `network_connection` with `destination.domain` | No source fills `destination.domain` yet: Tetragon reports IP addresses and eslogger has no network events |
| AW-EX-005 | `deferred` | No source records DNS queries |
| AW-AG-003 | Log source `process_creation` instead of `agent_tool` | The pipeline widens `process.command_line` to Bash tool commands, so one rule covers hooks and sensors |
| AW-AG-001 | 5-minute `temporal_ordered` window instead of "within N tool calls" | Sigma correlations count time, not events |
| AW-AG-002 | Sensitive path only, without "not under the session cwd" | Comparing two fields is not portable across backends |
| AW-PE-005 | Any agent write to an MCP client config, excluding the agent rewriting its own `~/.claude.json`, without the "mcpServers set grows" diff | Needs a config-diff source; the M1 snapshot is not an event stream |
| AW-MCP-004 | Temp and download directories only, without the unpinned `npx -y` check | Needs version parsing, not expressible with portable modifiers |

The backlog `logic` text of each entry says the same, and the README Section
8 table points to this ADR.

## Consequences

- One definition per correlation; changing a rule and forgetting to
  regenerate its monitor fails CI.
- AW-CA-005 and AW-EX-006 need network events, which only Tetragon (Linux)
  provides today; on macOS they cannot fire until a network source exists.
- AW-EX-005, the config diff of AW-PE-005 and the `npx -y` part of
  AW-MCP-004 remain open work, listed in `docs/milestones/M4.md`.
