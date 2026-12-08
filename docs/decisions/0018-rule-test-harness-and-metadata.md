# 0018. Rule test harness, rule metadata conventions and generated rule pages

- **Status:** accepted
- **Date:** 2026-12-08

## Context

README M4 asks for `tests/test_rules.py`, which runs the SQLite backend
against positive and negative logs and fails CI on missing tests, a bad
UUID, missing tags or a wrong level. AGENTS.md adds `sigma check`, ATT&CK
plus ATLAS/OWASP tags, `falsepositives` and a generated docs page per rule
(`scripts/gen_docs.py`). Section 8 of the README is the backlog
(`backlog/rules.yaml`, ADR 0003) that each rule must match.

## Decision

1. **Rule identity.** Every rule document has a Sigma `name`. A detection is
   named after its backlog identifier (`AW-CA-001`) and lives in
   `rules/<backlog category>/`; correlation rules live in
   `rules/correlation/sequence/` or `rules/correlation/threshold/`.
   Correlation base rules are named `aw_base_<words>`, have level
   `informational`, are referenced by a correlation with `generate: false`,
   and live next to the correlations that use them (so
   `scripts/convert_all.sh` converts one directory per group). Rule UUIDs
   are `uuid5` of a fixed project namespace and the rule name, so they are
   stable and unique.
2. **Tags** are exactly the backlog's identifiers, written as
   `attack.t1552.001`, `atlas.aml.t0051.001` and `owasp.llm01-2026` (the
   colon of OWASP identifiers becomes a hyphen, because Sigma tags may not
   contain one). ATT&CK tactic tags derived from the catalogue are allowed.
   Tuning advice goes in a custom `tuning` list attribute.
3. **`agentwatch rules validate`** (`agentwatch.detection.ruleset`) checks
   what `sigma check` cannot: names, kind, level and log source against the
   backlog, tags against the backlog and the pinned catalogue (ADR 0004),
   directory, required attributes, every field the rule tests against the
   event schema (a misspelt field makes a rule silently never match), and
   that each backlog entry is implemented by a rule or an analytic, or
   marked `deferred` with a reason.
4. **`sigma check`** runs with all validators except three, listed with
   reasons in `.sigma-validation.yml`: `attacktag` and `d3_fendtag`
   download MITRE data from unpinned upstream branches at check time (item 3
   checks tags against the pinned catalogue instead), and `namespace_tag`
   has a fixed namespace list without `atlas` or `owasp`. Two rules match a
   literal `*` (permission rules `Bash(*)`, `rm -rf /*`) and are excluded
   from `escaped_wildcard` by UUID.
5. **The engine** (`agentwatch.detection.engine`) converts rules with the
   SQLite backend's `zircolite` output (query plus required fields, or a
   correlation plan), loads events into an in-memory table with one
   `COLLATE NOCASE` column per dotted field (Sigma matching is
   case-insensitive), runs single-event queries directly and correlation
   plans with the backend's own runtime. Missing columns are added as NULL,
   so a `not` filter on a field an event lacks behaves as in Lucene. The
   table and column names are quoted identifiers and every value is a bound
   parameter; the three string-built SQL lines carry a justified
   suppression (issue #42).
6. **Test logs** are NDJSON files `tests/logs/<rule name>/positive_*.ndjson`
   and `negative_*.ndjson`; each event must validate against the event
   schema. Every detection, base rule and analytic needs at least one of
   each. `tests/test_rules.py` runs each file as its own test case, so a
   failure names the rule and file; `agentwatch rules test` runs the same
   code from the command line.
7. **`agentwatch rules docs` replaces `scripts/gen_docs.py`**, for the same
   reason as ADRs 0011, 0012 and 0016: one typed, tested code path. It
   writes one page per backlog entry under `docs/rules/` (rule source,
   mapping, false positives, tuning, test logs, status) and keeps the pages
   in the `mkdocs.yml` navigation between marker comments. CI runs it with
   `--check`.

## Consequences

- A rule cannot merge without matching the backlog, both kinds of test log
  and a current docs page; renaming a field in the schema breaks the rules
  that use it in CI rather than in production.
- The harness proves the Sigma logic on SQLite. OpenSearch differs in a few
  places (keyword case sensitivity, `flat_object`, `ip` fields), so the lab
  end-to-end test re-runs every test log against OpenSearch (ADR 0019).
