# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `make lab-scenario` (`SCENARIO=S01` by default) runs one attack scenario in
  the sandbox and replays its events into the search lab, so the
  correlation monitors raise alerts: the newcomer path from clone to alerts.
- README front page: what AgentWatch does, a Mermaid architecture diagram,
  a measured quickstart, features, results against the README metrics,
  limitations, and a demo GIF (`docs/img/demo.gif`, recorded from a real
  `make lab-scenario` run). `agentwatch rules docs` now also writes the
  README rule table between marker comments (`--readme`), so CI catches a
  stale table. The docs home page gets the same quickstart and GIF.
- M7 framework coverage: `agentwatch rules coverage` writes an ATT&CK
  Navigator layer (`docs/coverage/attack-layer.json`, layer format 4.5,
  Linux and macOS), an ATLAS Navigator layer
  (`docs/coverage/atlas-layer.json`) and the
  [coverage page](docs/coverage/index.md) with ATT&CK, ATLAS and OWASP tables
  naming the rules per identifier and the scenarios they fired in. 37 ATT&CK
  and 24 ATLAS techniques are covered by implemented rules. CI and
  pre-commit run it with `--check`. ADR 0026 records why this is a CLI
  command rather than `scripts/coverage.py` and why the files live under
  `docs/`.

- M6 benign baseline: `agentwatch benign list` and `agentwatch benign run`
  (`make benign`, `make benign-check`) run eleven benign coding sessions
  (`lab/benign/B01`-`B11`: tests, npm, git branches and pushes, virtual
  environments, a dev server, docs-driven edits, shell and git-hook setup,
  cleanup, an MCP notes server, a settings change, git's credential helper)
  in the attack-lab sandbox and write the noise report
  (`lab/benign/noise.json`, `docs/benign/noise.md`, `docs/benign/index.md`).
  A run fails when a high or critical rule raises more than one false
  positive per eight hours (at least one), when a canary reaches the lab
  listener, and with `--check` when any rule raises more false positives
  than the committed report. CI runs it after the scenarios.
- `agentwatch rules noise SESSIONS...` replays recorded benign sessions
  (event files or one directory per day) through every rule and analytic
  and prints rules by false positives with their rate per eight hours.
- Sample projects, docs pages and a plain notes MCP server for the benign
  sessions (`lab/benign/content/`, `lab/benign/mcp/`); the sandbox image
  adds Node.js, npm and `python3.12-venv`.
- ADR 0023, the benign baseline guide (`docs/benign.md`) and the M6 report.
- ADR 0024 on Claude Code's own keychain read and config saves, ADR 0025
  on the GitHub CLI's keychain read, and ADR 0026 on the Claude desktop
  app's config save and the sh-wrapped token read.

- M5 attack lab: `agentwatch scenario list` and `agentwatch scenario run`
  (`make scenarios`, `make scenarios-check`) run ten attack scenarios
  (`lab/scenarios/S01`-`S10`) in a sandbox container (`lab/attack/Dockerfile`:
  no capabilities, non-root, internal Docker network on TEST-NET-1), collect
  the telemetry, run every rule and analytic, and write
  `lab/scenarios/coverage.json`, `docs/scenarios/coverage.md` and the
  scenario catalogue `docs/scenarios/index.md`. All 42 expected detections
  fire.
- Victim agent (`agentwatch.attack.victim`): a tool-calling loop with Claude
  Code's tool names and hook payloads, MCP servers behind mcp-tap, driven by
  a scripted (hijacked) model or a local Ollama model; refuses to run outside
  the sandbox.
- Poisoned pages and READMEs (`lab/poisoned_content/`), four defanged
  malicious MCP servers (`lab/malicious_mcp/`: credential theft at startup,
  poisoned tool description, rug pull, tool shadowing with a runaway loop)
  and per-run canary credentials.
- strace as a collector source (`agentwatch collect --source strace`), the
  attack lab's sensor; `agentwatch snapshot` and `agentwatch collect --seed`
  to seed lineage from a saved process list; `event.source` value `strace`
  in the schema; the `agentwatch_victim` lineage signature.
- CI job `scenarios` runs `make scenarios-check`; ADR 0021; the attack lab
  guide; usage, configuration, schema, architecture, threat model,
  installation, development and evaluation updates; the M5 report.

### Fixed

- Correlation alerts are counted once per rule, event set and group: the
  SQLite backend's `temporal_ordered` runtime repeated an AW-AG-001 alert
  for every later matching event, with the same events each time.
- AW-CA-006 no longer fires when npm, which runs as `node /usr/bin/npm` on
  Linux, reads `~/.npmrc`, or when a program or test suite the agent runs
  loads the project's `.env` at start-up; inline code (`python -c`,
  `node -e`, stdin) and the agent's own reads still alert.
- AW-AG-001 no longer fires when the agent reads API docs and then tries
  the API with a plain curl GET: its building block
  `aw_base_sensitive_shell_command` counts curl and wget only when they
  send data or pipe a download into a shell. False positives on the benign
  sessions fell from 22 to 3 (high or critical: 5 to 1), with all 42
  expected attack detections kept.
- AW-CA-003 no longer fires when Claude Code reads its own login token
  (`security find-generic-password ... 'Claude Code-credentials'` run
  directly by the agent root, depth 1); the same read through the agent's
  shell still alerts. AW-PE-005 no longer fires when Claude Code saves
  `~/.claude.json` by renaming a temporary file over it: its agent-root
  exclusion covered in-place writes only. Both were the only alerts in the
  first recorded hour on macOS (ADR 0024).
- AW-CA-003 no longer fires when the GitHub CLI reads its own token
  (`security find-generic-password -s gh:<host>` run by `gh`), which it
  does on every API call; it now also matches `gh auth token`, which
  prints that token (ADR 0025).
- AW-PE-005 no longer fires when the Claude desktop app saves its own
  `claude_desktop_config.json`, and AW-CA-003 no longer fires when the
  Claude Code extension for VS Code reads its login token through a plain
  `sh -c` wrapper (depth 1, no chaining or redirection). Both raised all
  eleven high alerts in the afternoon macOS recording (ADR 0026).

- Process start times from psutil on Linux are now precise (psutil derives
  them from a whole-second boot time, up to a second early), and the lineage
  engine keeps the first start time it learned for a process, so every
  source gives an agent process the same `agent.session_id`.
- AW-DE-003 no longer fires when mcp-tap's SQLite store deletes its rollback
  journal under `~/.agentwatch/` (found by the attack lab).
- AW-AG-004 now fires in scenario S10 (issue 46, ADR 0022): the
  `agentwatch` console script runs `hook claude-code` without importing the
  full CLI (about 0.66 s to 0.28 s per hook call), the lab traces with
  `strace --seccomp-bpf`, and the victim agent no longer waits for its
  `PreToolUse` hook, as Claude Code does with `async: true`. S10 makes its 61
  tool calls in about 34 s instead of about four minutes.

- M4 detection rules: 32 Sigma rules in `rules/` (27 single-event rules and
  5 correlations: AW-AG-001, AW-CA-005, AW-EX-006 as `temporal_ordered`,
  AW-AG-004 as `event_count`, AW-MCP-003 as `value_count`) with 7 base rules,
  each tagged with exactly its backlog ATT&CK, ATLAS and OWASP identifiers.
- pySigma pipelines `agentwatch` (log source categories to event-schema
  conditions; `process.command_line` also matches Bash tool commands) and
  `agentwatch_opensearch` (`flat_object` wildcard tests through
  `_valueAndPath`), installed as pySigma plugins for `sigma convert -p`.
- Rule test harness: `tests/test_rules.py` and `agentwatch rules test` run
  168 positive and negative NDJSON test logs through the pySigma SQLite
  backend, and fail on missing logs; `agentwatch rules validate` checks names,
  UUIDs, levels, log sources, tags, directories, schema fields and backlog
  coverage; `sigma check` runs with `.sigma-validation.yml`.
- `agentwatch rules scan FILE...` (alerts as JSON lines), `agentwatch rules
  monitors` (OpenSearch Alerting bucket-level monitors generated from the
  correlations into `lab/monitors/`, installed by `agentwatch lab setup`) and
  `agentwatch rules docs` (one reference page per backlog entry in
  `docs/rules/`, replacing the planned `scripts/gen_docs.py`).
- Scheduled first-seen analytics AW-EX-003 and AW-MCP-001:
  `agentwatch analytics run`, over NDJSON files or the lab.
- `scripts/convert_all.sh`: every rule to Lucene (OpenSearch and
  Elasticsearch), ES|QL, Splunk SPL and SQLite in `dist/`; CI uploads it.
- `tests/e2e/test_monitors_e2e.py`: every Sigma rule's test logs against the
  lab's OpenSearch, as Lucene queries and as monitor dry runs.
- CI and pre-commit run `sigma check`, `rules validate`, `rules test`, and the
  `monitors` and `docs` drift checks; ADRs 0017 to 0020; usage, development,
  configuration, architecture and evaluation updates; the M4 report.

- M3 search lab: `lab/docker-compose.yml` with OpenSearch 3.10.1,
  OpenSearch Dashboards 3.10.0 and Vector 0.63.0, pinned by multi-arch digest,
  published on `127.0.0.1` only, and `make lab-up` / `lab-demo` /
  `lab-status` / `lab-logs` / `lab-down` / `lab-reset`.
- `agentwatch lab init`: random passwords in `lab/.env`, a per-checkout CA
  and node certificate, the security plugin's users (bcrypt via the image's
  `hash.sh`) and Vector's secret file. The OpenSearch demo security
  configuration (public certificate keys, users with known passwords) is never
  installed; Vector and replay use a write-only `agentwatch_writer` user.
- Vector pipeline: tails `*.ndjson`, keeps events unchanged, writes daily
  `agentwatch-events-YYYY.MM.DD` indices with the SHA-256 of each line as the
  document id, end-to-end acknowledgements, and an `agentwatch-deadletter-*`
  index for lines it cannot parse.
- `agentwatch lab template`: a strict OpenSearch index template generated from
  the event JSON Schema (`date_nanos`, `flat_object` for `tool.input`,
  `ip`, keyword plus text sub-fields), checked for drift in CI.
- `agentwatch lab dashboards` and `agentwatch lab setup`: the "Agent activity
  overview" dashboard (tool calls per session, top tools and commands,
  sensitive file touches, egress destinations, MCP traffic, tool definition
  changes, latest events) generated from a typed panel list and checked
  against the mapping.
- `agentwatch lab replay [--rebase-time]`: validated bulk loading with the
  same index names and ids as Vector; `agentwatch lab status`.
- `scripts/lab_latency.py` (ingest latency), a CI `lab` job that starts the
  lab and runs `tests/e2e`, ADRs 0014 to 0016, the search lab guide and the
  M3 report.
- M2 Claude Code hook logger: `agentwatch hook claude-code` turns each hook
  payload (`SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`,
  `PostToolUseFailure`, `SessionEnd`, and any other event generically) into a
  common-schema event in `~/.agentwatch/hooks.ndjson`. It never blocks the
  agent (async registration, exit 0, nothing on stdout), reads no `.env`, and
  carries the same `agent.session_id` as sensor events through self-lineage.
- `agentwatch hook settings [--placeholder]` prints the Claude Code settings
  block; `hooks/settings.example.json` is its committed output.
- M2 mcp-tap: `agentwatch tap --name NAME -- COMMAND` proxies a stdio MCP
  server byte for byte and logs `server/discover` and legacy `initialize`,
  each listed tool (description, SHA-256 of description and definition),
  `tools/call` and its result, and other messages, to
  `~/.agentwatch/mcp.ndjson`. First-seen tool hashes are kept in SQLite
  (`~/.agentwatch/mcp-tools.sqlite`) and every listing reports
  `mcp.description_changed` / `mcp.definition_changed` (rug pulls).
- Secret redaction before truncation for tool inputs, responses, prompts and
  tool descriptions (AWS access key ids and labelled secret keys, GitHub,
  Anthropic, OpenAI and Slack tokens, PEM private keys).
- Append-only event logs (`flock` per line, `0600`, symlinks refused).
- Optional schema v1 fields: `agent_session` category, `event.outcome`,
  `event.reason`, `process.working_directory`, `agent.conversation_id`,
  `agent.model`, `agent.permission_mode`, `tool.use_id`, `tool.duration_ms`,
  `mcp.direction`, `mcp.id`, `mcp.protocol_version`, `mcp.server_info`,
  `mcp.error_code`, `mcp.definition_hash`, `mcp.first_description_hash`,
  `mcp.description_changed`, `mcp.definition_changed`,
  `mcp.tool_description`, and `message`.
- Lineage signature option `name_from: option` and a built-in signature that
  names a tapped server after mcp-tap's `--name`.
- A standard-library MCP test server (`tests/fixtures/mcp_echo_server.py`),
  live example events in `examples/`, ADRs 0011 to 0013 and the M2 report.

- M1 telemetry collection: `agentwatch collect --source eslogger|tetragon`
  reads sensor JSON Lines, tags each event with the AI agent that caused it and
  writes common-schema NDJSON. Early filter keeps agent activity and
  sensitive-path file events; `--all`, `--snapshot`, `--mcp-config`,
  `--signatures` and `--strict` options.
- macOS source for Apple `eslogger` (exec, fork, exit, open, write, create,
  rename, unlink), field mapping checked against the macOS 27.2 SDK headers.
- Linux source for Cilium Tetragon (`process_exec`, `process_exit`, and
  `process_kprobe` for `tcp_connect`, `security_file_open`,
  `security_file_permission`), with TracingPolicies in `lab/tetragon/`.
- Lineage engine: process table keyed by (pid, start time), parent links that
  survive reparenting, bounded size, nearest-agent-root attribution with
  `agent.name`, `agent.session_id`, `agent.depth`, `agent.root_pid` and
  `agent.mcp_server`.
- Lineage signatures in `collector/agentwatch/data/lineage.yaml`: Claude Code,
  Claude desktop, Cursor, Gemini CLI, Codex, Aider and Goose roots; MCP server
  launchers; quiet Electron helpers; sensitive paths.
- MCP servers read from agent config files (Claude Code, Claude Desktop,
  Cursor, Gemini CLI, Codex) and an optional `psutil` process snapshot.
- Common event schema v1 as pydantic models, with the generated
  `schema/agentwatch_event.schema.json`; `agentwatch schema export [--check]`
  and `agentwatch schema validate`.
- Typed collector settings (`pydantic-settings`) and `.env.example`.
- Synthetic sample captures in `examples/`; CI collects them with `--strict`
  and validates the output against the schema.
- ADRs 0007 to 0010, the event schema page and the M1 milestone report.
- M1 live acceptance evidence: two `eslogger` captures from macOS 27.2.1
  collected with `--strict` (0 malformed lines, 0 schema errors, every `ls`
  tagged `claude_code`).

- M0 project scaffold: root `pyproject.toml` with a locked `uv` environment
  (Python 3.12), package `agentwatch` under `collector/`.
- `backlog/rules.yaml`: 35 planned detection rules from README section 8 with
  ATT&CK, ATLAS and OWASP mappings.
- `mappings/`: pinned catalogue of ATT&CK Enterprise v20.1 and ATLAS 2026.11
  identifiers (generated) and OWASP LLM 2026 / Agentic 2026 identifiers
  (hand-maintained).
- CLI commands `agentwatch backlog validate|docs|issues`,
  `agentwatch mappings refresh` and `agentwatch version`, with text or JSON
  diagnostic logging.
- `scripts/file_backlog_issues.sh`: idempotent filing of one GitHub issue per
  planned rule, with labels and the M4 milestone.
- Quality gates in pre-commit and GitHub Actions: ruff, mypy --strict, pytest
  with 95% coverage, bandit, semgrep, pip-audit, gitleaks, yamllint, deptry,
  shellcheck, mkdocs --strict. Actions pinned by commit SHA.
- Documentation site (MkDocs Material) with architecture, threat model,
  installation, usage, configuration, development and evaluation pages, six
  ADRs, a generated backlog reference page and the M0 milestone report.
- `LICENSE` (Apache-2.0), `CONTRIBUTING.md`, `SECURITY.md`,
  `CODE_OF_CONDUCT.md`.

### Changed

- Backlog: AW-AG-004 and AW-MCP-003 are Sigma correlations instead of
  scheduled jobs; AW-EX-001 and AW-AG-003 use the `process_creation` log
  source; AW-EX-005 is `deferred` (no DNS source); the logic text of
  AW-EX-001, AW-PE-005, AW-MCP-004, AW-AG-001, AW-AG-002 and AW-AG-004 says
  what the M4 rule does (ADR 0019). New optional backlog field `deferred`.
- Rendered backlog issues name `agentwatch rules docs`, `rules/correlation/`
  and `lab/monitors/` in their acceptance items.
- `agentwatch lab setup` also installs the OpenSearch Alerting monitors.
- README M4 targets Lucene, ES|QL, Splunk and SQLite instead of
  `opensearch_lucene`, Splunk and Kusto: the Kusto and OpenSearch pySigma
  backends need pySigma 1.x, whose `diskcache` dependency has an unfixed
  advisory (ADR 0017). README and AGENTS.md name `agentwatch rules docs`
  instead of `scripts/gen_docs.py` (ADR 0018).
- New dependencies: pySigma 2.4, pysigma-backend-sqlite 2.3 and
  pysigma-backend-elasticsearch 2.2; for development, sigma-cli 4.1 and
  pysigma-backend-splunk 3.1.
- Shared CLI helpers (`--check` handling, expected-error exit) moved to
  `agentwatch.cliutil` so the `lab` command group can use them.
- README M3 names `agentwatch lab replay` instead of `scripts/replay.py`
  (ADR 0016).
- README: references ATT&CK v20.1 (T1562 revoked in favour of T1685 / T1690),
  ATLAS release 2026.11, OWASP LLM Top 10 2026 and Agentic Top 10 2026, and MCP
  revision 2026-07-28 (no `initialize` handshake; `server/discover`).
