# 0015. Vector ingest: unchanged events, content-hash ids, dead letters

- **Status:** accepted
- **Date:** 2026-12-08

## Context

README M3: "Vector config: tail `*.ndjson` → OpenSearch index
`agentwatch-events-*`". The files Vector reads are already AgentWatch events
(collector, hook logger and mcp-tap output, ADR 0013), so the pipeline needs
no parsing logic of its own. Vector 0.63.0 (checked 2026-12-08) brought two
changes that shape the configuration: environment variables are no longer
interpolated into the config by default (since 0.57), and a templated sink
target must start with a literal prefix.

## Decision

1. **Events pass through unchanged.** The `remap` transform only checks
   that a line is a JSON object with an RFC 3339 `@timestamp` and replaces
   the Vector envelope with the event itself, so Vector's own `file`, `host`
   and `timestamp` fields never collide with the schema's.
2. **Daily index from the event time:** `agentwatch-events-YYYY.MM.DD`
   (UTC) with the literal prefix in the sink, which also confines Vector's
   dynamic index names to that prefix.
3. **Document id = SHA-256 of the line.** Re-reading a file (lost
   checkpoint, rotation) or replaying it with `agentwatch lab replay`, which
   uses the same rule, overwrites instead of duplicating. The helper fields
   are dropped with `encoding.except_fields`.
4. **Dead letters, not silent drops.** Lines that fail the checks are
   rerouted (`reroute_dropped`) to `agentwatch-deadletter-YYYY.MM.DD` with the
   raw line, the source file and Vector's drop reason.
5. **End-to-end acknowledgements** on both sinks, so the file source
   checkpoints a line only after OpenSearch accepted it.
6. **The writer password comes from Vector's `directory` secret backend**
   (`lab/.state/secrets/vector/`, `0600`), not from an environment
   variable, and Vector runs as the host user so it can read the `0600` logs
   in `~/.agentwatch` read-only.
7. **Order of start-up:** `make lab-up` starts OpenSearch and Dashboards,
   runs `agentwatch lab setup` (templates, dashboards), and only then starts
   Vector (compose profile `ingest`). `lab setup` fails if an event index
   exists without the strict mapping.

Schema validation stays where it is: the collector, hook logger and tap emit
valid events by construction, `agentwatch lab replay` validates every line
before sending, and the strict index mapping (ADR 0016) rejects unknown
fields from any writer.

## Consequences

- A document OpenSearch rejects (for example an unknown field under the
  strict mapping) is logged by Vector and counted as an error; it does not
  reach the dead-letter index, which only holds lines Vector itself refused.
- Identical lines are stored once. Two distinct events producing the same
  line would need the same microsecond timestamp, process and fields, which
  the sources do not emit.
