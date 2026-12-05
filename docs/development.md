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
| `scripts/` | Repository automation (`file_backlog_issues.sh`) |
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

## Writing code

- Pure logic in its own module, I/O at the edges (`fileio`, `cli`).
- One exception type per module (`BacklogError`, `CatalogError`,
  `FileInputError`, `RefreshError`); the CLI maps them to exit code 1.
- Google-style docstrings on every public function and class.
- No `print` for diagnostics: use `logging.getLogger("agentwatch.<module>")`.
- Tests next to the behaviour they cover, with at least one negative or edge
  case per feature.

## Architecture decisions

Write an ADR in `docs/decisions/` for any non-trivial choice, and add it to the
`nav` in `mkdocs.yml`. See
[ADR 0001](decisions/0001-record-architecture-decisions.md) for the format.
