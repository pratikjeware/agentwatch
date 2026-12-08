# 0016. Index template and dashboards generated from the schema; replay as a CLI command

- **Status:** accepted
- **Date:** 2026-12-08

## Context

README M3 asks for an index template "mapping key fields as `keyword`", an
"Agent activity overview" dashboard, and `scripts/replay.py`. A hand-written
template drifts from `schema/agentwatch_event.schema.json` as soon as a field
is added, and OpenSearch then guesses its type from the first document seen.
Dashboards saved objects store JSON inside JSON strings, which cannot be
reviewed by hand.

## Decision

1. **`agentwatch lab template`** builds `lab/opensearch/index-template.json`
   from the JSON Schema with fixed rules (strings `keyword` with
   `ignore_above: 8191`, dates `date_nanos`, `destination.ip` as `ip`, free
   text as `text`, `command_line` and paths with a `.text` sub-field,
   `tool.input` as `flat_object`) and `dynamic: strict`. A schema construct
   without a rule fails generation. CI runs it with `--check`.
2. **`date_nanos`** because events from one process often share a
   millisecond and their order matters for reading a session.
3. **`flat_object` for `tool.input`**, whose keys depend on the tool: one
   mapping entry instead of one per key ever seen, while
   `tool.input.command:"ls"` stays searchable. Checked on OpenSearch 3.10.1:
   `flat_object` takes no `ignore_above`, and a single value over 32766 bytes
   rejects the document. The hook logger already bounds each string to 4096
   characters (ADR 0011), which stays under that limit.
4. **`agentwatch lab dashboards`** renders the saved objects from a typed
   panel list in `agentwatch.lab.dashboards`, and fails if a panel
   aggregates on a field the generated mapping does not make aggregatable.
5. **Replay is `agentwatch lab replay`, not `scripts/replay.py`**, for the
   same reason as ADRs 0011 and 0012: one typed, tested code path that shares
   settings, the TLS client and the schema validator. The README task now
   names the command.

## Consequences

- Adding a schema field means re-running `agentwatch schema export` and
  `agentwatch lab template`; CI fails until both are committed.
- `tool.input` keys cannot be aggregated in Dashboards (`flat_object`
  limitation); the "Top commands" panel therefore uses sensor
  `process.command_line`, and hook commands are searched in Discover.
