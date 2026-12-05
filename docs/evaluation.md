# Evaluation

AgentWatch's results are measured with the metrics in README section 11. M0
produces no detection results yet; this page defines the metrics and records
how to reproduce the numbers that M0 does report.

## Metric definitions

| Metric | Definition | Target | First measured |
|---|---|---|---|
| Rules shipped | Sigma rules (and scheduled analytics) merged with passing tests | ≥ 30 | M4 |
| Rule test coverage | Rules with at least one positive and one negative test log, divided by all rules | 100% | M4 |
| Scenario detection rate | Expected rule firings observed across lab scenarios S01 to S10, divided by expected firings | ≥ 90% | M5 |
| False-positive rate | Alerts from `high` and `critical` rules per 8 hours of recorded benign agent sessions | ≤ 1 | M6 |
| Backends supported | SIEM query languages every rule converts to without error | ≥ 3 | M4 |
| ATLAS techniques covered | Distinct ATLAS technique IDs across shipped rules | ≥ 8 | M4 (planned: M0) |
| Mean time to alert | Seconds from event timestamp to alert in the lab | < 60 s | M3 / M5 |

## Datasets

No datasets are used in M0. Benign baselines (M6) and attack scenarios (M5)
will be recorded in the lab; their source, licence and labelling method will be
documented here when they exist.

## M0 numbers and how to reproduce them

| Number | Value | Command |
|---|---|---|
| Planned rules | 35 | `uv run agentwatch backlog validate` |
| Distinct ATT&CK techniques in the plan | 38 | Summary block of `uv run agentwatch backlog docs` output page |
| Distinct ATLAS techniques in the plan | 24 | Same page |
| Issues filed | 35 | `gh api "repos/pratikjeware/agentwatch/issues?labels=detection-rule&state=all&per_page=100" --jq length` |
