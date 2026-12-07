# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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

- README: references ATT&CK v20.1 (T1562 revoked in favour of T1685 / T1690),
  ATLAS release 2026.11, OWASP LLM Top 10 2026 and Agentic Top 10 2026, and MCP
  revision 2026-07-28 (no `initialize` handshake; `server/discover`).
