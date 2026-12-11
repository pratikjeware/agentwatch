# 0020. Scheduled first-seen analytics in Python

- **Status:** accepted
- **Date:** 2026-12-08

## Context

README M4 asks for "first-seen scheduled analytics (AW-EX-003, AW-MCP-001)
over OpenSearch". Both need a long baseline: "this MCP server never
contacted this destination in the last 30 days" and "this tool's
description differs from the one first seen". Sigma has no first-seen
construct, and an OpenSearch query or monitor cannot compare a detection
window with a 30-day baseline per key without a terms aggregation over every
value, which grows with the data.

## Decision

1. **Analytics are Python** (`agentwatch.detection.analytics`), declared as
   `FirstSeenSpec` values: the events to read (`event.category`,
   `event.action`), the key fields, the value fields (first present wins)
   and a mode.
2. **Two modes.**
   - `new_value` (AW-EX-003): a finding for each (key, value) pair seen in
     the detection window but not in the baseline before it. Values are
     compared lower-cased. The value is `destination.domain` when a source
     records it, else `destination.ip`.
   - `changed_from_first` (AW-MCP-001): a finding for each event in the
     window whose value differs from the first value ever seen for its key
     and from the value just before it. A changed description therefore
     raises one finding when it changes, not one per run for as long as it
     stays changed, and changing back to the approved description is not a
     finding.
3. **One function for files and the cluster.** `run_first_seen` takes any
   iterable of events. `agentwatch analytics run FILE...` reads NDJSON;
   without files it reads the lab with `search_after` paging (1,000 per
   page, at most 200,000 events per run, then it fails and asks for a
   shorter baseline) and prints one JSON finding per line. Defaults: a 1-hour
   window and a 30-day baseline, which a scheduler (cron, launchd) runs
   every hour.
4. **Same test logs as the rules.** `tests/logs/AW-EX-003/` and
   `tests/logs/AW-MCP-001/` hold positive and negative logs; the harness
   evaluates each with the window ending at its newest event.

## Consequences

- No new service: an analytic is a CLI call, testable without a cluster.
- Findings are printed, not written back to OpenSearch or alerted on;
  routing them is not part of the roadmap yet.
- The baseline read is bounded; a busy cluster with more than 200,000
  matching events in 30 days needs a shorter baseline or a summary index,
  which is future work.
