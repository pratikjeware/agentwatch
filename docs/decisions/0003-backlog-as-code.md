# 0003. The rule backlog is code; issues and docs are generated

- **Status:** accepted
- **Date:** 2026-12-05

## Context

M0's acceptance criterion is "every planned rule has an issue with ATT&CK/ATLAS
mapping". Hand-written issues drift from the README and from each other, and
nothing checks that a typed technique ID exists.

## Decision

- `backlog/rules.yaml` is the single source of truth for planned rules: ID,
  title, category, log source, kind, level, logic, data sources and mappings.
- `agentwatch backlog validate` enforces the schema (pydantic, unknown fields
  rejected), ID format and category prefix, uniqueness, at least one ATT&CK and
  one ATLAS identifier per rule, and that every identifier exists in the pinned
  catalogue under the right framework.
- `agentwatch backlog docs` renders `docs/reference/backlog.md`; CI and
  pre-commit run it with `--check` so the committed page cannot go stale.
- `agentwatch backlog issues` renders one issue payload per rule.
  `scripts/file_backlog_issues.sh` files them with `gh api`, creating labels
  (`detection-rule`, `M4`, one per category) and the M4 milestone. Each issue
  body carries a hidden `<!-- agentwatch-rule-id: AW-... -->` marker so the
  script is idempotent.
- Issues are filed against milestone M4, where the rules are written. A GitHub
  Projects board is optional and created by the maintainer, because the
  Projects API is GraphQL-only and not needed for the acceptance criterion.

## Consequences

- Adding a rule means editing one YAML entry, then running `validate`, `docs`
  and the filing script.
- In M4 the Sigma rule files become the source of truth for implemented rules;
  the backlog then tracks only rules not yet written.
- The planned count is 35 rules (README section 8), above the README target of
  30.
