# 0017. Sigma toolchain, the `agentwatch` processing pipeline and the conversion targets

- **Status:** accepted
- **Date:** 2026-12-08

## Context

README M4 asks for a pySigma pipeline, at least 30 rules, a SQLite test
harness and `scripts/convert_all.sh` producing at least three backends, and
names `opensearch_lucene`, `splunk` and `kusto` as the targets. AgentWatch
rules use a custom `logsource.product: agentwatch` and name schema fields
directly (`file.path`, `agent.session_id`), so no upstream pipeline applies.

Versions checked on 2026-12-08 against PyPI and each project's source:
pySigma 2.4.0, pysigma-backend-sqlite 2.3.0, pysigma-backend-elasticsearch
2.2.0, pysigma-backend-splunk 3.1.0, sigma-cli 4.1.2. The Kusto backend
(pysigma-backend-kusto) and the OpenSearch backend
(pysigma-backend-opensearch) still require pySigma < 2. pySigma 1.x depends on
diskcache 5.6.3, which has an unfixed advisory (CVE-2025-69872,
PYSEC-2026-2447), so locking either backend fails the `pip-audit` gate
(ADR 0006).

## Decision

1. **pySigma 2.x only.** Runtime dependencies: pySigma, the SQLite backend
   (test harness and `agentwatch rules test/scan`) and the Elasticsearch
   backend (Lucene for the OpenSearch monitors). Development dependencies:
   sigma-cli and the Splunk backend, used only by `scripts/convert_all.sh`.
2. **Conversion targets** are Lucene (`opensearch.txt` and
   `elasticsearch.txt`), Elasticsearch ES|QL, Splunk SPL and SQLite, which
   meets the "at least 3 backends" criterion. The Elasticsearch backend's
   Lucene output is the query-string syntax OpenSearch accepts, so it
   replaces the OpenSearch backend. Kusto is dropped until its backend
   supports pySigma 2. The README's M4 task names the new targets.
3. **One Python pipeline, `agentwatch`** (`agentwatch.detection.pipeline`),
   registered as a pySigma plugin through the `sigma.pipelines` namespace
   package, so `sigma convert -p agentwatch` and the Python code use the
   same object. For each supported Sigma category it adds the event-schema
   condition (for example `process_creation` → `event.action` in
   `exec, tool_call`). In `process_creation` rules it widens
   `process.command_line` to `[process.command_line, tool.input.command]`,
   so one rule covers sensor exec events and agent Bash tool calls. Any other
   product or category fails conversion instead of matching everything.
4. **An add-on pipeline, `agentwatch_opensearch`**, for Lucene that runs in
   OpenSearch. The lab maps `tool.input` as `flat_object` (ADR 0016), and
   OpenSearch 3.10.1 matches a wildcard on a `flat_object` sub-field only as
   a prefix: in the lab, `tool.input.command:cat*` matched and
   `tool.input.command:*ssh*` did not. The add-on rewrites string tests on
   `tool.input.<key>` to `tool.input._valueAndPath` with the value prefixed
   by `tool.input.<key>=`, which matched every pattern. The flat-object
   field list is checked against the generated mapping in a unit test.
5. **Portable modifiers only**: `contains`, `startswith`, `endswith`, `all`,
   `exists` and `cidr`. No `|re`, whose dialect differs per backend. A
   literal `*` in a value is escaped as `\*`.

## Consequences

- Rules are written once and convert without errors to four targets; CI
  uploads the `dist/` output as an artifact.
- No Kusto (Microsoft Sentinel / Defender) output until upstream moves to
  pySigma 2; adding it back is one line in `scripts/convert_all.sh`.
- OpenSearch keyword matching is case-sensitive while Sigma, SQLite and
  Splunk compare case-insensitively. The rules use the lower-case forms that
  tools write; a mixed-case evasion would pass in OpenSearch only. Tracked as
  a known gap in `docs/milestones/M4.md`.
- Sequence correlations (`temporal_ordered`) convert only to SQLite; in
  OpenSearch they run as generated monitors (ADR 0019).
