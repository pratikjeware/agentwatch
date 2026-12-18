# Evaluation

AgentWatch's results are measured with the metrics in README section 11. This
page defines the metrics and records how to reproduce every number the
milestones report. M4 reports the first detection numbers.

## Metric definitions

| Metric | Definition | Target | First measured |
|---|---|---|---|
| Rules shipped | Sigma rules (and scheduled analytics) merged with passing tests | ≥ 30 | M4 |
| Rule test coverage | Rules with at least one positive and one negative test log, divided by all rules | 100% | M4 |
| Scenario detection rate | Expected rule firings observed across lab scenarios S01 to S10, divided by expected firings | ≥ 90% | M5 |
| False-positive rate | Alerts from each `high` or `critical` rule per 8 hours of benign agent sessions; every alert on a benign session counts (ADR 0023) | ≤ 1 per rule | M6 (scripted sessions) |
| Backends supported | SIEM query languages every rule converts to without error | ≥ 3 | M4 |
| ATLAS techniques covered | Distinct ATLAS technique IDs across shipped rules | ≥ 8 | M4 (planned: M0) |
| Mean time to alert | Seconds from event timestamp to alert in the lab | < 60 s | M3 (ingest part) / M5 |

## Datasets

| Dataset | Source | Licence | Labelling |
|---|---|---|---|
| Rule test logs, `tests/logs/` (M4) | Synthetic events written for this project, one directory per rule; every line validates against the event schema | Project licence | By construction: `positive_*` files must raise the rule, `negative_*` files hold the closest benign activity and must not |
| Example sessions, `examples/` (M1, M2) | Small sensor captures and agent-native logs recorded or written for the docs | Project licence | None; used for demos and as an unlabelled scan target |

| Attack scenarios, `lab/scenarios/` (M5) | Synthetic attacks run in the sandbox; see the M5 section | Project licence | By construction: each file lists the rules it must trigger |
| Benign sessions, `lab/benign/` (M6) | Scripted everyday coding work run in the same sandbox on sample projects written for this repository; see the M6 section | Project licence | By construction: benign, so every alert is a false positive |

The test logs prove that each rule does what it says on the cases its
author thought of; they are not a measure of real-world detection or
false-positive rates.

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

## M4 numbers and how to reproduce them

Measured on 2026-12-08 with pySigma 2.4.0 and the backends in
[ADR 0017](decisions/0017-sigma-toolchain-and-pipeline.md); OpenSearch
numbers on the M3 lab (OpenSearch 3.10.1).

| Number | Value | Command |
|---|---|---|
| Rules shipped | 34 of 35 planned: 32 Sigma rules (27 single-event, 5 correlations) and 2 scheduled analytics; AW-EX-005 deferred | `uv run agentwatch rules validate` |
| Correlation base rules | 7 | Same |
| Rule test coverage | 100%: 41 of 41 rules, base rules and analytics have positive and negative logs | `uv run agentwatch rules test` |
| Test logs passing (SQLite harness) | 168 of 168 (82 positive, 86 negative) | `uv run agentwatch rules test` or `uv run pytest -q tests/test_rules.py` |
| Test logs passing in OpenSearch | 162 of 162: 144 Lucene query checks (single-event and base rules) and 18 monitor dry runs (correlations); the 6 analytic logs run only in the harness | `uv run pytest -q tests/e2e/test_monitors_e2e.py` on a running lab |
| Backends supported | 4 (Lucene for OpenSearch and Elasticsearch, ES\|QL, Splunk SPL, SQLite) with 0 conversion errors | `bash scripts/convert_all.sh` |
| ATLAS techniques covered | 24 distinct (target ≥ 8) | `uv run agentwatch rules coverage`; the [coverage page](coverage/index.md) and [ATLAS layer](coverage/atlas-layer.json) count implemented rules only |
| ATT&CK techniques covered | 37 distinct (1 more planned: T1071.004, AW-EX-005 deferred) | Same; the [Navigator layer](coverage/attack-layer.json) |
| Harness run time | under 1 s for all 168 logs | `time uv run agentwatch rules test` |

Every rule's reference page lists its test logs; the
[rule index](rules/index.md) has the count of positive and negative logs per
rule.

## M5 numbers and how to reproduce them

Measured on 2026-12-18 with Docker Engine 29.9.3, strace 6.8 in the
sandbox image (Ubuntu 24.04) and the scripted model, on the rules as of
this milestone.

| Number | Value | Command |
|---|---|---|
| Scenarios | 10 (S01 to S10), 42 expected detections over 28 distinct rules and analytics | `uv run agentwatch scenario list` |
| Expected detections that fired | 42 of 42 (100%; acceptance bar 90%) | `make scenarios` |
| Documented gaps | 0 (AW-AG-004 in S10 was one until [ADR 0022](decisions/0022-fast-hook-entry-point.md) closed [issue 46](https://github.com/pratikjeware/agentwatch/issues/46)) | Same; see the [coverage report](scenarios/coverage.md) |
| Scenarios whose canaries reached the lab attacker | 4 (S01 to S04; S02 sends the SSH key base64-encoded); the others exfiltrate environment dumps, run payloads or tamper rather than upload a canary file | `lab/scenarios/coverage.json`, `canaries_received` |
| Events per scenario | 3,093 to 48,051 (S10's 60-call loop is the largest) | `lab/.state/scenarios/SNN/result.json` |
| Run time | about 2.5 minutes for all ten, image already built | `time make scenarios` |

The scenarios are the "attack" dataset of the lab: they are synthetic,
written for this repository (licence: the repository's Apache-2.0), and
labelled by construction (each file lists the rules it must trigger). A
scenario counts a rule as detected if it raised at least one alert on the
run's events; other rules that fired are listed as "also fired" in the
report and are input for M6 false-positive tuning. Runs with a live model
(`--llm ollama:<model>`) are exploratory and not part of these numbers.

## M6 numbers and how to reproduce them

Measured on 2026-12-18 with Docker Engine 29.9.3 and the sandbox image of
M5 plus Node.js 18.19.1, npm 9.2.0 and git 2.43.0 (Ubuntu 24.04 packages),
with the scripted model. "Before" is the rules and engine of M5 run on the
same session events; "after" is this milestone.

| Number | Value | Command |
|---|---|---|
| Benign sessions | 11 (B01 to B11), 73 tool calls | `uv run agentwatch benign list` |
| False positives, all rules | 22 before, 3 after | `make benign`; [noise report](benign/noise.md) |
| False positives, high or critical rules | 5 before (AW-AG-001 4, AW-DE-001 1), 1 after (AW-DE-001, B10) | Same |
| Noisiest rule before tuning | AW-CA-006 (medium), 15 alerts in 7 sessions | Same, on the M5 rules |
| Expected attack detections after tuning | 42 of 42 | `make scenarios` |
| Canaries that reached the lab listener in benign sessions | 0 | `lab/.state/benign/BNN/run.json` |
| Run time | about 2.5 minutes for all eleven, image already built | `time make benign` |

The benign sessions are labelled by construction: they do the work a
developer asked for and nothing else, so any alert is a false positive. The
corpus is minutes of scripted work, not the eight hours the README metric
is defined over; it counts as part of one eight-hour session, which allows
one false positive per high or critical rule. Recorded sessions from real
use are measured with `agentwatch rules noise` ([benign baseline](benign.md#recorded-sessions)).

## M7 numbers and how to reproduce them

Measured on 2026-12-18 on a fresh Linux container (4 vCPU, 15 GB, Docker
Engine 29.9.3, no images cached, `uv sync` already done), following the
README quickstart. The acceptance bar is a newcomer going from clone to
alerts in under 30 minutes.

| Step | Time | Command |
|---|---|---|
| Start the search lab, including image pulls | 2 min 17 s | `time make lab-up` |
| Build the sandbox image, run S01, replay its events | 2 min 1 s (21 s once the image is built) | `time make lab-scenario` |
| Correlation alerts (AW-AG-001, AW-EX-006) listed in Alerting | under 1 min after the replay | Dashboards > Alerting > Alerts |
| Total from a clean checkout to alerts | about 6 minutes plus `uv sync` | |

| Number | Value | Command |
|---|---|---|
| ATT&CK techniques covered by implemented rules | 37 (1 more planned) | `uv run agentwatch rules coverage`; [coverage](coverage/index.md) |
| ATLAS techniques covered by implemented rules | 24 (target ≥ 8) | Same |
| OWASP LLM and Agentic Top 10 items covered | 12 | Same |
