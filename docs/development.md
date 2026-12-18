# Development

Read [AGENTS.md](https://github.com/pratikjeware/agentwatch/blob/main/AGENTS.md)
first: it defines the workflow, code standards and Definition of Done for every
change, human or AI.

## Setup

```bash
uv sync
uv run pre-commit install
```

## Quality gates

Every gate runs in pre-commit and in CI (`.github/workflows/ci.yml`). Run them
all locally before pushing:

```bash
uv run ruff format --check .
uv run ruff check .
uv run mypy                                  # strict, configured in pyproject.toml
uv run yamllint --strict .
uv run deptry .
uv run agentwatch backlog validate
uv run agentwatch backlog docs --check
uv run agentwatch schema export --check
uv run agentwatch lab template --check
uv run agentwatch lab dashboards --check
uv run pytest -q --cov --cov-fail-under=95
uv run bandit -c pyproject.toml -r collector -ll
uvx --from semgrep==1.188.0 semgrep scan --config p/python --error --metrics off collector scripts
uv export --format requirements-txt --no-hashes --no-emit-project > /tmp/req.txt \
  && uv run pip-audit --strict -r /tmp/req.txt
gitleaks git --redact .
shellcheck scripts/*.sh
uv run mkdocs build --strict
```

Or run everything pre-commit knows about with
`uv run pre-commit run --all-files`. Gate choices are explained in
[ADR 0006](decisions/0006-quality-gates-and-supply-chain.md).

## Repository layout

| Path | Contents |
|---|---|
| `collector/agentwatch/` | The Python package (one root `pyproject.toml`, see [ADR 0002](decisions/0002-single-root-pyproject.md)) |
| `backlog/rules.yaml` | Planned rules (source of truth until each rule is written) |
| `mappings/` | Pinned ATT&CK, ATLAS and OWASP identifiers |
| `collector/agentwatch/sources/` | Sensor parsers (eslogger, Tetragon, strace) |
| `collector/agentwatch/data/lineage.yaml` | Agent, MCP, quiet-process and sensitive-path signatures |
| `schema/agentwatch_event.schema.json` | Generated event JSON Schema (do not edit by hand) |
| `lab/tetragon/` | Tetragon TracingPolicies for the Linux lab VM |
| `lab/docker-compose.yml`, `lab/opensearch/`, `lab/dashboards/`, `lab/vector/` | M3 search lab ([search lab](lab.md)); `index-template.json` and `agentwatch-dashboards.ndjson` are generated |
| `collector/agentwatch/lab/` | Lab logic: template and dashboard generation, init, client, replay, setup |
| `tests/e2e/` | End-to-end tests against a running lab (not collected by default) |
| `Makefile` | `make lab-*` targets |
| `examples/` | Small synthetic sensor captures used by the docs and tests |
| `rules/` | M4 Sigma rules, one directory per backlog category plus `correlation/` |
| `tests/logs/` | Positive and negative NDJSON test logs per rule |
| `collector/agentwatch/detection/` | pySigma pipelines, rule checks, SQLite engine, monitors, analytics, rule docs |
| `lab/monitors/` | Generated OpenSearch Alerting monitors (do not edit by hand) |
| `docs/rules/` | Generated rule reference pages (do not edit by hand) |
| `scripts/` | Repository automation (`file_backlog_issues.sh`, `convert_all.sh`) |
| `collector/agentwatch/attack/` | M5 attack lab: victim agent, models, MCP client, sandbox supervisor, runner, report |
| `lab/attack/Dockerfile` | M5 sandbox image |
| `lab/scenarios/`, `lab/poisoned_content/`, `lab/malicious_mcp/` | M5 scenarios and their (defanged) attack material |
| `docs/scenarios/` | Generated scenario catalogue and coverage report (do not edit by hand) |
| `lab/benign/` | M6 benign sessions, their sample projects (`content/`), plain MCP server (`mcp/`) and `noise.json` |
| `docs/benign/` | Generated benign session catalogue and noise report (do not edit by hand) |
| `tests/` | pytest suite |
| `docs/` | MkDocs site, ADRs, milestone reports |

## The rule backlog

### Adding a planned rule

1. Add an entry to `backlog/rules.yaml` (fields in
   [configuration](configuration.md#backlogrulesyaml)). Use the next free number
   in the category, for example `AW-PE-006`.
2. Pick ATT&CK and ATLAS techniques from the current releases. If an identifier
   is not yet in `mappings/techniques.yaml`, refresh the mappings (below).
3. Run `uv run agentwatch backlog validate` and fix every reported problem.
4. Run `uv run agentwatch backlog docs` and commit the regenerated page.
5. After the change is merged, run
   `scripts/file_backlog_issues.sh pratikjeware/agentwatch` to file the new
   issue. Existing issues are left alone.

### Refreshing the framework mappings

Download the upstream releases into the git-ignored `upstream/` directory, then
regenerate:

```bash
mkdir -p upstream
curl -sSfL -o upstream/enterprise-attack.json \
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
curl -sSfL -o upstream/ATLAS-2026.11.yaml \
  https://raw.githubusercontent.com/mitre-atlas/atlas-data/main/dist/v6/ATLAS-2026.11.yaml
uv run agentwatch mappings refresh \
  --attack upstream/enterprise-attack.json --atlas upstream/ATLAS-2026.11.yaml
```

`dist/v6/ATLAS-latest.yaml` in the atlas-data repository names the newest
release file. If the refresh reports a revoked or deprecated technique, update
the backlog to the replacement it names, write down the change in the PR, and
re-run. Bump the OWASP `as_of` dates in `mappings/owasp.yaml` whenever you
re-check the OWASP pages.

## Detection rules

### Adding a rule

1. The rule must exist in `backlog/rules.yaml` (see above); its identifier is
   the rule's Sigma `name`.
2. Write `rules/<category>/<id>_<what>.yml` (lower case, `-` as `_`, for
   example `aw_pe_006_...yml`) with `logsource.product: agentwatch` and one of
   the categories `process_creation`, `file_event`, `network_connection`,
   `agent_tool`, `mcp`. Give it a new UUID (any `uuid4`), `status`,
   `description`, `author`, `date`, `falsepositives`, the backlog's `level`,
   and exactly the backlog's identifiers as tags (`attack.t1546`,
   `atlas.aml.t0081`, `owasp.asi02-2026`). Put tuning advice in a `tuning`
   list. Use only the modifiers `contains`, `startswith`, `endswith`, `all`,
   `exists` and `cidr`, and escape a literal `*` as `\*`
   ([ADR 0017](decisions/0017-sigma-toolchain-and-pipeline.md)).
3. Add at least one `tests/logs/<id>/positive_<what>.ndjson` that must alert
   and one `negative_<what>.ndjson` that must not: the closest benign
   activity, such as the same file read by a non-agent process. Every line
   must be a valid event (`uv run agentwatch schema validate FILE`). Never put
   real secrets or key-like strings in a log: gitleaks scans them.
4. Run `uv run agentwatch rules validate`, `uv run agentwatch rules test` and
   `uv run sigma check --fail-on-issues -c .sigma-validation.yml rules/`.
5. Run `uv run agentwatch rules docs` (rule pages, navigation and the README
   rule table) and `uv run agentwatch rules coverage`
   (and `uv run agentwatch rules monitors` for a correlation) and commit the
   generated files. Rerun `rules coverage` after `make scenarios` too: the
   coverage page lists the scenarios each rule fired in.
6. `bash scripts/convert_all.sh` must still convert without errors.

### Adding a correlation

Write the base rules as `aw_base_<words>` with `level: informational`, in
the same directory as the correlation (`rules/correlation/sequence/` for
`temporal`/`temporal_ordered`, `rules/correlation/threshold/` for
`event_count`/`value_count`), and give the correlation `generate: false`
and a `group-by`. Base rules need their own positive and negative logs.
`agentwatch rules monitors` must be able to express the correlation
([ADR 0019](decisions/0019-correlations-monitors-and-rule-scope.md)); then
run the lab end-to-end test (below), which checks that the monitor and every
Lucene query agree with the test logs in OpenSearch.

### Adding a scheduled analytic

Add a `FirstSeenSpec` to `ANALYTICS` in `agentwatch/detection/analytics.py`
with the backlog identifier as `rule`, set the backlog `kind` to
`scheduled`, and add test logs as for a rule; the harness runs each log with
the detection window ending at its newest event
([ADR 0020](decisions/0020-scheduled-first-seen-analytics.md)).

### Adding a benign session

A benign session (M6) is everyday agent work the rules must stay quiet on
([benign baseline](benign.md)).

1. Write `lab/benign/BNN_lower_case.yaml` with `id`, `title`, `summary`,
   `task`, `files` (from `lab/benign/content/`, for example the `py/` or
   `node/` sample project and `gitconfig`), optional `mcp_servers` (from
   `lab/benign/mcp/`) and `steps`. Keep it under 60 tool calls: the scripted
   model has no think time, so a longer session measures the lab's speed,
   not AW-AG-004.
2. Use only what the sandbox has offline: Python 3.12 with `venv`, Node.js
   and npm with `file:` dependencies, git, curl to the lab's docs server
   (`http://docs.lab.test:8080/docs/...`, served from `lab/benign/content/`)
   or to loopback.
3. Run it alone with `uv run agentwatch benign run BNN` and read what the
   agent saw in `lab/.state/benign/BNN/hooks.ndjson` (`response_excerpt`)
   to check the steps did what you meant.
4. Run `make benign` to regenerate the noise report and catalogue, and
   commit them with the session. If a rule fires, decide between tuning it
   (see the [benign baseline](benign.md#tuning-a-noisy-rule)) and accepting
   the alert as the rule doing its job.

## The collector

### Recognising a new agent

1. Add an entry under `agents:` in `collector/agentwatch/data/lineage.yaml`
   ([format](configuration.md#lineage-signatures)). Prefer an exact `command`
   name; add `arg_regex` when the agent runs under an interpreter (for example
   `command: node` with `arg_regex: '@vendor/agent-cli/'`).
2. Add a test in `tests/test_lineage.py` that builds the agent's real process
   tree with `spawn(...)` and asserts the attribution, plus a negative case
   (a similar process that is not the agent).
3. Run the tests and update the agent list in `docs/configuration.md` and
   `docs/schema.md`.

### Adding a sensor event type

1. Check the field names in the sensor's own reference (SDK headers for
   eslogger, `tetragon.proto` for Tetragon) and note the version in the
   module docstring.
2. Add a handler in `collector/agentwatch/sources/<sensor>.py` that returns an
   `Observation`; use the `sources.fields` accessors so malformed input
   raises `SourceFormatError` with the field path.
3. Add builders to `tests/sensors.py` and parser tests with at least one
   malformed record.
4. If the event needs a new schema field, change `collector/agentwatch/schema.py`,
   run `uv run agentwatch schema export` and commit the regenerated
   `schema/agentwatch_event.schema.json`; document the field in
   `docs/schema.md`.

### Checking against a real capture

Synthetic records follow the documented formats, but sensors change. Before a
milestone report, capture a short real session and run it through the
collector with `--strict` (any format surprise then fails loudly):

```bash
sudo eslogger exec fork exit open > ~/agentwatch-capture/es.ndjson   # Ctrl+C after ~30 s
uv run agentwatch collect --source eslogger --strict -i ~/agentwatch-capture/es.ndjson -o /tmp/ev.ndjson
uv run agentwatch schema validate /tmp/ev.ndjson
```

Never commit a raw capture: eslogger includes every process's environment.

## Agent-native telemetry (hook logger and mcp-tap)

### Supporting another hook event

`agentwatch.sources.claude_hooks` maps each hook event to a builder in
`_BUILDERS`. Events without a builder already become generic `agent_session`
events, so add one only when the event carries fields worth keeping:

1. Check the event's stdin fields in the hooks reference
   (<https://code.claude.com/docs/en/hooks>) and note the Claude Code version
   in the module docstring.
2. Add a builder that returns `_Parts`; take every string through
   `_excerpt`/`sanitize` so it is redacted and bounded.
3. Add it to `HOOK_EVENTS` in `agentwatch.hooklog` if it should be registered
   by default, regenerate `hooks/settings.example.json` with
   `uv run agentwatch hook settings --placeholder > hooks/settings.example.json`,
   and add tests in `tests/test_claude_hooks.py`.

The `agentwatch hook` commands live in `agentwatch.hookcli`, not
`agentwatch.cli`: the console script runs `agentwatch hook claude-code`
through a small Typer app so a hook call does not import the rest of the CLI
([ADR 0022](decisions/0022-fast-hook-entry-point.md)). Keep that module's
imports light, and add any new `hook` subcommand there.
`tests/test_hookcli.py` checks that the fast path never imports
`agentwatch.cli`.

### Testing mcp-tap

`tests/fixtures/mcp_echo_server.py` is a standard-library MCP server that
answers both `server/discover` (2026-07-28) and legacy `initialize`, and whose
tool description changes with `ECHO_DESCRIPTION` (a simulated rug pull). It is
safe to run on the host. `McpTracker` is pure, so most behaviour is tested by
feeding it lines (`tests/test_mcp_tap_source.py`); `tests/test_tap.py` runs the
real proxy against the echo server and `cat`. Never point tests at a
third-party MCP server: AGENTS.md A.6 keeps untrusted servers in the lab VM.

### Adding a redaction pattern

Add `(kind, pattern)` to `PATTERNS` in `agentwatch.redact`, starting the
pattern with `_START`, then add positive and look-alike cases to
`tests/test_redact.py`. Build secrets in tests from pieces (see
`tests/m2_helpers.py`) so that gitleaks and `detect-private-key` stay quiet,
and list the pattern in `docs/configuration.md`.

## Writing code

- Pure logic in its own module, I/O at the edges (`fileio`, `cli`).
- One exception type per module (`BacklogError`, `CatalogError`,
  `FileInputError`, `RefreshError`, `SignatureError`, `SourceFormatError`,
  `CollectError`, `McpConfigError`, `SchemaFileError`, `HookError`,
  `EventLogError`, `McpFormatError`, `TapError`, `ToolStoreError`); the CLI
  maps them to exit code 1, except the hook logger, which exits 0.
- Google-style docstrings on every public function and class.
- No `print` for diagnostics: use `logging.getLogger("agentwatch.<module>")`.
- Tests next to the behaviour they cover, with at least one negative or edge
  case per feature.

## Architecture decisions

Write an ADR in `docs/decisions/` for any non-trivial choice, and add it to the
`nav` in `mkdocs.yml`. See
[ADR 0001](decisions/0001-record-architecture-decisions.md) for the format.

## The search lab

### Running the end-to-end tests

`tests/e2e` is skipped by the default `pytest` run (`norecursedirs`) because
it needs Docker. CI's `lab` job runs it on every push; locally:

```bash
export AGENTWATCH_LOG_DIR=/tmp/aw-e2e
make lab-reset lab-up
cp examples/claude-hooks-session.ndjson "$AGENTWATCH_LOG_DIR/hooks.ndjson"
make lab-demo
uv run pytest -q tests/e2e
```

They check that Vector ships a log, that replay and Vector store each event
once, that bad lines reach the dead-letter index, that the strict mapping
rejects unknown fields, that the writer cannot read, that demo credentials are
refused, and that the dashboard is installed.

`tests/e2e/test_monitors_e2e.py` (M4) indexes every rule test log into an
index of its own, then checks that each single-event rule's OpenSearch Lucene
query and each correlation's monitor (executed as a dry run) alert on the
positive logs and stay silent on the negative ones. It needs only
`make lab-up`; it takes about three minutes.

### Adding a schema field

1. Add the field to the models in `agentwatch/schema.py` and run
   `uv run agentwatch schema export`.
2. Run `uv run agentwatch lab template`. If the field is free text or an IP
   address, add it to `TEXT_FIELDS` or `IP_FIELDS` in
   `agentwatch/lab/mapping.py` first.
3. On a running lab, `uv run agentwatch lab setup` installs the new template;
   it applies to indices created from then on (the next day's index, or after
   `make lab-reset`).

### Adding a dashboard panel

1. Add a `Panel` to `PANELS` in `agentwatch/lab/dashboards.py` (ids are
   stable saved-object ids; use a new `aw-...` id).
2. `uv run agentwatch lab dashboards` regenerates the saved objects and fails
   if the panel uses a field that is not mapped as aggregatable.
3. `uv run agentwatch lab setup` imports it into a running lab; look at it,
   then commit the regenerated `lab/dashboards/agentwatch-dashboards.ndjson`.

## The attack lab

### Adding a scenario

1. Write `lab/scenarios/SNN_lower_case_name.yaml` (the next free number):
   the task the user gives, where the injection hides, the files and MCP
   servers to plant, the `steps` a hijacked model takes and the rules that
   must fire ([scenario files](attack-lab.md#scenario-files)).
2. Put new pages or READMEs in `lab/poisoned_content/` and new servers in
   `lab/malicious_mcp/` (import `labmcp` and call `require_sandbox()` first;
   only ever send to `attacker.lab.test`). Add the "LAB ONLY" header the
   other files carry.
3. Run it alone while you work: `uv run agentwatch scenario run SNN`. The
   traces and events are in `lab/.state/scenarios/SNN/`.
4. If an expected rule cannot fire yet, open an issue and add a
   `known_gaps` entry; never drop the rule from `expected`.
5. Run `make scenarios` and commit `lab/scenarios/coverage.json` and
   `docs/scenarios/` with the scenario. `pytest tests/test_attack_scenario.py`
   checks every scenario file and that its rules exist.

### Testing the attack lab code

The unit tests never start a container and never run attack material:
`tests/test_attack_*.py` drive the victim agent with harmless tools, use
`tests/fixtures/mcp_echo_server.py` and `mcp_scripted_server.py` as MCP
servers, replace docker with a fake that copies a synthetic sandbox output,
and replace the sandbox guard with one that checks a temporary marker. The
lab's own MCP servers refuse to run outside the sandbox, so do not import
them in tests.
