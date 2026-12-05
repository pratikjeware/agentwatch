# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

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
