# 0006. Quality gates and CI supply-chain hardening

- **Status:** accepted
- **Date:** 2026-12-05

## Context

AGENTS.md A.4 lists the gates that must pass locally and in CI from M0 onwards.
Some need concrete choices.

## Decision

| Gate | Choice | Reason |
|---|---|---|
| Format and lint | ruff, rule sets including `C90` (complexity 10), `D` (Google docstrings), `S` (bandit rules), `PL` | One fast tool; complexity and docstring rules enforce A.3 |
| Lint exceptions | `FBT001`/`FBT002` (Typer flags are boolean parameters by design) and `TRY400` (CLI errors are one actionable line, not a traceback); test files allow `assert` and magic numbers | Each is explained in `pyproject.toml`; there are no inline `noqa` comments |
| Types | `mypy --strict` with the pydantic plugin | A.3 |
| Coverage | `--cov-fail-under=95` on the whole package | Everything in M0 is detection or scoring core, which A.4 sets at 95% |
| Code security | bandit `-ll` and semgrep `p/python` (semgrep run via `uvx` at a pinned version, not a project dependency) | semgrep's dependency tree is large and would dominate the lockfile. One justified `nosemgrep` exists, at the CLI error boundary ([issue #1](https://github.com/pratikjeware/agentwatch/issues/1)) |
| Dependency audit | pip-audit over `uv export` of the lockfile | Audits exactly what is locked |
| Secrets | gitleaks 8.30.1 (pre-commit hook; in CI the release binary, verified by SHA-256, scans full history) | Avoids the licence-key requirement of the gitleaks GitHub Action for organisations |
| Docs | `mkdocs build --strict`; mkdocs pinned `<2` | mkdocs-material 9.8 itself requires `mkdocs<2,>=1.6`. Material for MkDocs announces end of life on 2027-05-05 (critical fixes until then) and names Zensical as its successor; migration tracked in [issue #2](https://github.com/pratikjeware/agentwatch/issues/2) |
| YAML | `yamllint --strict` over the whole repository | `rules/` is covered automatically once it exists |
| Unused dependencies | deptry | A.3 "no unused dependencies" |
| CI actions | Pinned by full commit SHA with the tag in a comment; `permissions: contents: read`; `persist-credentials: false` | Protects against tag hijacking and limits token scope |

The Sigma-specific gates (`sigma check rules/`, `scripts/convert_all.sh`, the
rule test harness) are added in M4 together with the first rule, because they
need pySigma backends and a processing pipeline that M4 defines.

## Consequences

- The gates run in `.pre-commit-config.yaml` and `.github/workflows/ci.yml`.
- Updating a pinned action or tool means updating its SHA or checksum in the
  same change.
