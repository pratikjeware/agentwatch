"""Command-line interface: ``agentwatch <group> <command>``.

M0 ships two command groups:

* ``backlog``: validate the detection backlog, render its docs page, and
  render GitHub issue payloads.
* ``mappings``: rebuild the pinned ATT&CK/ATLAS catalogue from upstream data.

Every command exits non-zero on failure and logs the reason; see
``docs/usage.md`` for examples and expected output.
"""

import json
import logging
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Annotated

import typer

from agentwatch import __version__
from agentwatch.backlog import BacklogError, Rule, load_backlog, parse_backlog_file
from agentwatch.catalog import Catalog, CatalogError
from agentwatch.fileio import FileInputError
from agentwatch.logconfig import LogFormat, configure_logging
from agentwatch.refresh import RefreshError, build_catalog, dump_catalog, load_atlas, load_attack
from agentwatch.render import issue_labels, render_backlog_page, render_issue

logger = logging.getLogger("agentwatch.cli")

DEFAULT_BACKLOG = Path("backlog/rules.yaml")
DEFAULT_MAPPINGS = Path("mappings")
DEFAULT_DOCS_PAGE = Path("docs/reference/backlog.md")
DEFAULT_TECHNIQUES = DEFAULT_MAPPINGS / "techniques.yaml"

_EXPECTED_ERRORS = (BacklogError, CatalogError, FileInputError, RefreshError)

app = typer.Typer(
    help="AgentWatch: detection-as-code for AI coding agents and MCP servers.",
    no_args_is_help=True,
    add_completion=False,
)
backlog_app = typer.Typer(help="Validate and render the detection backlog.", no_args_is_help=True)
mappings_app = typer.Typer(help="Maintain the pinned ATT&CK/ATLAS catalogue.", no_args_is_help=True)
app.add_typer(backlog_app, name="backlog")
app.add_typer(mappings_app, name="mappings")

BacklogOption = Annotated[
    Path, typer.Option("--backlog", help="Backlog YAML file.", dir_okay=False)
]
MappingsOption = Annotated[
    Path,
    typer.Option("--mappings", help="Directory of catalogue YAML files.", file_okay=False),
]
CheckOption = Annotated[
    bool,
    typer.Option("--check", help="Fail if the output file differs instead of writing it."),
]


@app.callback()
def main(
    log_format: Annotated[
        LogFormat, typer.Option("--log-format", help="Diagnostic log format.")
    ] = LogFormat.TEXT,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Log debug detail.")] = False,
) -> None:
    """Configure logging for every sub-command.

    Example:
        agentwatch --log-format json backlog validate
    """
    configure_logging(log_format, logging.DEBUG if verbose else logging.INFO, sys.stderr)


@app.command("version")
def version() -> None:
    """Print the installed AgentWatch version.

    Example:
        agentwatch version
    """
    typer.echo(f"agentwatch {__version__}")


@contextmanager
def _fail_on_expected_errors() -> Iterator[None]:
    """Turn known domain errors into a logged message and exit code 1."""
    try:
        yield
    except _EXPECTED_ERRORS as exc:
        # Semgrep's logging-error-without-handling misreads typer.Exit as propagation;
        # exiting is the handling here. Suppression tracked in issue #1.
        logger.error("%s", exc)  # nosemgrep
        raise typer.Exit(code=1) from exc


def _load(backlog: Path, mappings: Path) -> tuple[tuple[Rule, ...], Catalog]:
    paths = sorted(mappings.glob("*.yaml"))
    if not paths:
        msg = f"{mappings}: no catalogue files (*.yaml) found"
        raise CatalogError(msg)
    catalog = Catalog.from_files(paths)
    return load_backlog(backlog, catalog), catalog


def _write_or_check(path: Path, content: str, *, check: bool, regenerate: str) -> None:
    if check:
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current != content:
            logger.error("%s is out of date; run `%s`", path, regenerate)
            raise typer.Exit(code=1)
        logger.info("%s is up to date", path)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    logger.info("wrote %s", path)


@backlog_app.command("validate")
def backlog_validate(
    backlog: BacklogOption = DEFAULT_BACKLOG,
    mappings: MappingsOption = DEFAULT_MAPPINGS,
) -> None:
    """Validate the backlog schema and every ATT&CK/ATLAS/OWASP identifier.

    Example:
        agentwatch backlog validate --backlog backlog/rules.yaml
    """
    with _fail_on_expected_errors():
        rules, _ = _load(backlog, mappings)
    logger.info("backlog valid", extra={"rules": len(rules)})
    typer.echo(f"OK: {len(rules)} rules, all mappings verified")


@backlog_app.command("docs")
def backlog_docs(
    backlog: BacklogOption = DEFAULT_BACKLOG,
    mappings: MappingsOption = DEFAULT_MAPPINGS,
    out: Annotated[Path, typer.Option("--out", help="Markdown page to write.")] = DEFAULT_DOCS_PAGE,
    check: CheckOption = False,
) -> None:
    """Render the backlog reference page for the docs site.

    Example:
        agentwatch backlog docs --check
    """
    with _fail_on_expected_errors():
        rules, catalog = _load(backlog, mappings)
    page = render_backlog_page(rules, catalog)
    _write_or_check(out, page, check=check, regenerate="agentwatch backlog docs")


@backlog_app.command("issues")
def backlog_issues(
    backlog: BacklogOption = DEFAULT_BACKLOG,
    mappings: MappingsOption = DEFAULT_MAPPINGS,
    out: Annotated[
        Path | None, typer.Option("--out", help="JSON file to write; stdout if omitted.")
    ] = None,
) -> None:
    """Render GitHub issue payloads (JSON) for every backlog rule.

    The output is an object with ``labels`` (every label the issues need) and
    ``issues`` (one payload per rule). ``scripts/file_backlog_issues.sh``
    consumes it.

    Example:
        agentwatch backlog issues --out build/issues.json
    """
    with _fail_on_expected_errors():
        rules, catalog = _load(backlog, mappings)
    document = {
        "labels": issue_labels(rules),
        "issues": [render_issue(rule, catalog).model_dump(mode="json") for rule in rules],
    }
    text = json.dumps(document, indent=2) + "\n"
    if out is None:
        typer.echo(text, nl=False)
        return
    _write_or_check(out, text, check=False, regenerate="agentwatch backlog issues")


@mappings_app.command("refresh")
def mappings_refresh(
    attack: Annotated[
        Path, typer.Option("--attack", help="ATT&CK Enterprise STIX bundle (JSON).", dir_okay=False)
    ],
    atlas: Annotated[
        Path, typer.Option("--atlas", help="ATLAS release YAML (format 6).", dir_okay=False)
    ],
    backlog: BacklogOption = DEFAULT_BACKLOG,
    out: Annotated[Path, typer.Option("--out", help="Catalogue file to write.")] = (
        DEFAULT_TECHNIQUES
    ),
    check: CheckOption = False,
) -> None:
    r"""Rebuild the ATT&CK/ATLAS catalogue for the identifiers the backlog uses.

    Fails if any identifier is unknown, revoked or deprecated upstream.

    Example:
        agentwatch mappings refresh --attack enterprise-attack.json \
            --atlas ATLAS-2026.11.yaml
    """
    with _fail_on_expected_errors():
        rules = parse_backlog_file(backlog)
        document = build_catalog(
            load_attack(attack),
            load_atlas(atlas),
            _collect(rules, lambda rule: rule.attack),
            _collect(rules, lambda rule: rule.atlas),
        )
    _write_or_check(
        out, dump_catalog(document), check=check, regenerate="agentwatch mappings refresh"
    )


def _collect(rules: tuple[Rule, ...], field: Callable[[Rule], tuple[str, ...]]) -> set[str]:
    return {identifier for rule in rules for identifier in field(rule)}
