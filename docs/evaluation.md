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
| Mean time to alert | Seconds from event timestamp to alert in the lab | < 60 s | M3 (ingest part) / M5 |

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

## M3 numbers and how to reproduce them

Measured on 2026-12-08 in a Linux container (4 vCPU, 15 GB RAM, Docker
Engine 29.9.3) with OpenSearch 3.10.1, Dashboards 3.10.0 and Vector 0.63.0.

| Number | Value | Command |
|---|---|---|
| `make lab-up` from a clean state, images already pulled | 39 s | `make lab-reset && time make lab-up` |
| Example events replayed and indexed | 30 of 30, 0 rejected | `make lab-demo` |
| Ingest latency, line appended to a log until searchable (median of 10) | 2.05 s (range 1.93 to 4.04 s) | `AGENTWATCH_LOG_DIR=... uv run python scripts/lab_latency.py 10` |
| End-to-end lab checks | 9 of 9 pass | `uv run pytest -q tests/e2e` ([development](development.md#running-the-end-to-end-tests)) |

The ingest latency is the first part of "mean time to alert": it covers
Vector noticing the new line, its one-second batch, and OpenSearch's
one-second refresh. Rule evaluation (M4) adds to it.
