"""Command-line interface: ``agentwatch <group> <command>``.

Commands:

* ``collect`` (M1): read sensor output, tag events with the agent that caused
  them, and write common-schema NDJSON.
* ``schema`` (M1): export the event JSON Schema and validate event files.
* ``backlog`` (M0): validate the detection backlog, render its docs page, and
  render GitHub issue payloads.
* ``mappings`` (M0): rebuild the pinned ATT&CK/ATLAS catalogue from upstream data.

Every command exits non-zero on failure and logs the reason; see
``docs/usage.md`` for examples and expected output.
"""

import json
import logging
import pwd
import socket
import sys
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal, TextIO

import typer

from agentwatch import __version__
from agentwatch.backlog import BacklogError, Rule, load_backlog, parse_backlog_file
from agentwatch.catalog import Catalog, CatalogError
from agentwatch.collect import CollectError, Collector, CollectStats, Source, bounded_lines
from agentwatch.fileio import FileInputError
from agentwatch.lineage import LineageEngine
from agentwatch.logconfig import LogFormat, configure_logging
from agentwatch.mcpconfig import McpConfigError, discover_config_files, load_servers
from agentwatch.normalize import HostContext
from agentwatch.refresh import RefreshError, build_catalog, dump_catalog, load_atlas, load_attack
from agentwatch.render import issue_labels, render_backlog_page, render_issue
from agentwatch.schema import render_json_schema
from agentwatch.settings import Settings
from agentwatch.signatures import SignatureError, default_signatures_path, load_signatures
from agentwatch.snapshot import take_snapshot
from agentwatch.validate import SchemaFileError, load_validator, validate_file

logger = logging.getLogger("agentwatch.cli")

DEFAULT_BACKLOG = Path("backlog/rules.yaml")
DEFAULT_MAPPINGS = Path("mappings")
DEFAULT_DOCS_PAGE = Path("docs/reference/backlog.md")
DEFAULT_TECHNIQUES = DEFAULT_MAPPINGS / "techniques.yaml"
DEFAULT_SCHEMA = Path("schema/agentwatch_event.schema.json")
STDIO = Path("-")

_EXPECTED_ERRORS = (
    BacklogError,
    CatalogError,
    CollectError,
    FileInputError,
    McpConfigError,
    RefreshError,
    SchemaFileError,
    SignatureError,
)

app = typer.Typer(
    help="AgentWatch: detection-as-code for AI coding agents and MCP servers.",
    no_args_is_help=True,
    add_completion=False,
)
backlog_app = typer.Typer(help="Validate and render the detection backlog.", no_args_is_help=True)
mappings_app = typer.Typer(help="Maintain the pinned ATT&CK/ATLAS catalogue.", no_args_is_help=True)
schema_app = typer.Typer(help="Export and check the common event schema.", no_args_is_help=True)
app.add_typer(backlog_app, name="backlog")
app.add_typer(mappings_app, name="mappings")
app.add_typer(schema_app, name="schema")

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


@lru_cache(maxsize=1024)
def _user_name(uid: int) -> str | None:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return None  # uid without a passwd entry (e.g. a container user): leave name unset


def _build_engine(settings: Settings, mcp_config: list[Path], *, snapshot: bool) -> LineageEngine:
    signatures = load_signatures(settings.signatures or default_signatures_path())
    paths = [p for p in mcp_config if p != Path("auto")]
    if Path("auto") in mcp_config:
        paths += discover_config_files(Path.home())
    servers = load_servers(paths)
    engine = LineageEngine(signatures, servers, max_processes=settings.max_processes)
    if snapshot:
        engine.seed(take_snapshot())
    logger.info(
        "lineage engine ready",
        extra={"agents": len(signatures.agents), "configured_mcp_servers": len(servers)},
    )
    return engine


def _open_stream(stack: ExitStack, path: Path, mode: Literal["r", "w"], default: TextIO) -> TextIO:
    if path == STDIO:
        return default
    if "w" in mode:
        path.parent.mkdir(parents=True, exist_ok=True)
    try:
        return stack.enter_context(path.open(mode, encoding="utf-8"))
    except OSError as exc:
        msg = f"{path}: cannot open: {exc.strerror}"
        raise FileInputError(msg) from exc


def _log_stats(stats: CollectStats, out: Path) -> None:
    target = "stdout" if out == STDIO else str(out)
    logger.info(
        "collection finished: %d lines read, %d events written to %s, %d filtered out, "
        "%d ignored, %d malformed",
        stats.lines,
        stats.emitted,
        target,
        stats.filtered,
        stats.ignored,
        stats.malformed + stats.oversized,
        extra=vars(stats),
    )
    if stats.malformed or stats.oversized:
        logger.warning(
            "%d malformed and %d oversized line(s) were skipped",
            stats.malformed,
            stats.oversized,
        )


@app.command("collect")
def collect(
    *,
    source: Annotated[Source, typer.Option("--source", help="Telemetry source format.")],
    input_path: Annotated[
        Path, typer.Option("--input", "-i", help="Sensor JSON Lines; '-' reads stdin.")
    ] = STDIO,
    out: Annotated[
        Path, typer.Option("--out", "-o", help="NDJSON output; '-' writes stdout.")
    ] = STDIO,
    keep_all: Annotated[
        bool, typer.Option("--all", help="Emit every event, not only agent or sensitive ones.")
    ] = False,
    snapshot: Annotated[
        bool, typer.Option("--snapshot", help="Seed lineage from the running processes.")
    ] = False,
    mcp_config: Annotated[
        list[Path] | None,
        typer.Option(
            "--mcp-config",
            help="Agent MCP config file to learn server commands from; 'auto' reads the "
            "default per-user files. Repeatable.",
        ),
    ] = None,
    signatures: Annotated[
        Path | None,
        typer.Option(
            "--signatures", help="Lineage signature YAML (default: built-in).", dir_okay=False
        ),
    ] = None,
    strict: Annotated[
        bool, typer.Option("--strict", help="Stop at the first malformed line.")
    ] = False,
) -> None:
    r"""Tag sensor events with the AI agent that caused them and write NDJSON.

    Examples:
        sudo eslogger exec fork exit open write create rename unlink \
            | agentwatch collect --source eslogger --snapshot --out events.ndjson

        agentwatch collect --source tetragon -i tetragon.log --mcp-config auto
    """
    settings = Settings()
    if signatures is not None:
        settings = settings.model_copy(update={"signatures": signatures})
    host = HostContext(name=settings.host_name or socket.gethostname(), resolve_user=_user_name)
    with _fail_on_expected_errors(), ExitStack() as stack:
        engine = _build_engine(settings, mcp_config or [], snapshot=snapshot)
        collector = Collector(source, engine, host, keep_all=keep_all, strict=strict)
        reader = _open_stream(stack, input_path, "r", sys.stdin)
        writer = _open_stream(stack, out, "w", sys.stdout)
        try:
            collector.run(bounded_lines(reader, settings.max_line_chars), writer)
        finally:
            _log_stats(collector.stats, out)


@schema_app.command("export")
def schema_export(
    out: Annotated[Path, typer.Option("--out", help="Schema file to write.")] = DEFAULT_SCHEMA,
    check: CheckOption = False,
) -> None:
    """Write the JSON Schema generated from the event models.

    Example:
        agentwatch schema export --check
    """
    _write_or_check(out, render_json_schema(), check=check, regenerate="agentwatch schema export")


@schema_app.command("validate")
def schema_validate(
    files: Annotated[list[Path], typer.Argument(help="NDJSON event files.", dir_okay=False)],
    schema: Annotated[
        Path, typer.Option("--schema", help="JSON Schema file.", dir_okay=False)
    ] = DEFAULT_SCHEMA,
) -> None:
    """Check that every line of each file is a valid AgentWatch event.

    Example:
        agentwatch schema validate events.ndjson
    """
    with _fail_on_expected_errors():
        validator = load_validator(schema)
        reports = {path: validate_file(path, validator) for path in files}
    failed = False
    for path, report in reports.items():
        for problem in report.problems:
            logger.error("%s: %s", path, problem)
        failed = failed or not report.ok
        typer.echo(f"{path}: {report.events} events, {len(report.problems)} invalid")
    if failed:
        raise typer.Exit(code=1)
