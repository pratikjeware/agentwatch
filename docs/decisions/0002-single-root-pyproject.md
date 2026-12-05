# 0002. One root `pyproject.toml`, package under `collector/`

- **Status:** accepted
- **Date:** 2026-12-05

## Context

README section 6 shows `collector/pyproject.toml` with the package in
`collector/agentwatch/`, while AGENTS.md A.3 says `pyproject.toml` is the single
source of configuration and uses `uv` with a lockfile. Tests (`tests/`),
scripts and docs live at the repository root and need the same tool versions.

## Decision

- One `pyproject.toml` and one `uv.lock` at the repository root.
- The importable package stays at `collector/agentwatch/`, as in the README;
  hatchling packages it from there (`[tool.hatch.build.targets.wheel]`).
- Ruff, mypy, pytest, coverage, bandit and deptry are all configured in the
  root `pyproject.toml`. Development tools live in the `dev` dependency group.
- Python is pinned to 3.12 (`requires-python = ">=3.12,<3.13"`,
  `.python-version`).

## Consequences

- `uv sync` at the root gives a complete environment; there is no second
  project to keep in step.
- Future top-level components that are Python (`mcp_tap/`, `hooks/`) can either
  join this package or get their own ADR if they must ship separately.
- README section 6 is updated to show the root `pyproject.toml`.
