"""Command-line interface: ``agentwatch <group> <command>``.

Commands:

* ``collect`` (M1): read sensor output, tag events with the agent that caused
  them, and write common-schema NDJSON.
* ``schema`` (M1): export the event JSON Schema and validate event files.
* ``hook claude-code`` (M2): log one Claude Code hook event (run by Claude Code);
  defined in :mod:`agentwatch.hookcli`, which also has its fast entry point.
* ``tap`` (M2): proxy a stdio MCP server and log its JSON-RPC traffic.
* ``lab`` (M3): set up the OpenSearch lab and replay event files into it.
* ``rules`` (M4): validate, test, scan with and document the Sigma rules, and
  generate the OpenSearch monitors of the correlation rules.
* ``analytics`` (M4): run the scheduled first-seen analytics.
* ``backlog`` (M0): validate the detection backlog, render its docs page, and
  render GitHub issue payloads.
* ``mappings`` (M0): rebuild the pinned ATT&CK/ATLAS catalogue from upstream data.

Every command exits non-zero on failure and logs the reason; see
``docs/usage.md`` for examples and expected output.
"""

import json
import logging
import os
import pwd
import shlex
import socket
import sys
from collections.abc import Callable
from contextlib import AbstractContextManager, ExitStack
from dataclasses import replace
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal, TextIO

import typer

from agentwatch import __version__
from agentwatch.attack.benign_cli import benign_app
from agentwatch.attack.cli import scenario_app
from agentwatch.backlog import BacklogError, Rule, load_backlog, parse_backlog_file
from agentwatch.catalog import Catalog, CatalogError
from agentwatch.cliutil import CheckOption, fail_on, write_or_check
from agentwatch.collect import CollectError, Collector, CollectStats, Source, bounded_lines
from agentwatch.detection.cli import analytics_app, rules_app
from agentwatch.eventlog import EventLog, EventLogError, default_path
from agentwatch.fileio import FileInputError
from agentwatch.hookcli import SignaturesOption, current_host, global_options, hook_app
from agentwatch.hooklog import current_user
from agentwatch.lab.cli import lab_app
from agentwatch.lineage import LineageEngine
from agentwatch.mcpconfig import McpConfigError, discover_config_files, load_servers
from agentwatch.normalize import HostContext
from agentwatch.redact import redact
from agentwatch.refresh import RefreshError, build_catalog, dump_catalog, load_atlas, load_attack
from agentwatch.render import issue_labels, render_backlog_page, render_issue
from agentwatch.schema import (
    Agent,
    Process,
    render_json_schema,
)
from agentwatch.seedfile import SeedFileError, dump_images, load_images
from agentwatch.selflineage import attribute_chain
from agentwatch.settings import Settings
from agentwatch.signatures import (
    SignatureError,
    Signatures,
    default_signatures_path,
    load_signatures,
)
from agentwatch.snapshot import process_chain, take_snapshot
from agentwatch.sources.mcp_tap import McpTracker, TapContext
from agentwatch.tap import Tap, TapError, TapOptions
from agentwatch.toolstore import ToolStore, ToolStoreError
from agentwatch.validate import SchemaFileError, load_validator, validate_file

logger = logging.getLogger("agentwatch.cli")

DEFAULT_BACKLOG = Path("backlog/rules.yaml")
DEFAULT_MAPPINGS = Path("mappings")
DEFAULT_DOCS_PAGE = Path("docs/reference/backlog.md")
DEFAULT_TECHNIQUES = DEFAULT_MAPPINGS / "techniques.yaml"
DEFAULT_SCHEMA = Path("schema/agentwatch_event.schema.json")
STDIO = Path("-")

_EXPECTED_ERRORS = (
    SeedFileError,
    BacklogError,
    CatalogError,
    CollectError,
    EventLogError,
    FileInputError,
    McpConfigError,
    RefreshError,
    SchemaFileError,
    SignatureError,
    TapError,
    ToolStoreError,
)

app = typer.Typer(
    help="AgentWatch: detection-as-code for AI coding agents and MCP servers.",
    no_args_is_help=True,
    add_completion=False,
)
backlog_app = typer.Typer(help="Validate and render the detection backlog.", no_args_is_help=True)
mappings_app = typer.Typer(help="Maintain the pinned ATT&CK/ATLAS catalogue.", no_args_is_help=True)
schema_app = typer.Typer(help="Export and check the common event schema.", no_args_is_help=True)
app.add_typer(analytics_app, name="analytics")
app.add_typer(backlog_app, name="backlog")
app.add_typer(benign_app, name="benign")
app.add_typer(hook_app, name="hook")
app.add_typer(lab_app, name="lab")
app.add_typer(mappings_app, name="mappings")
app.add_typer(rules_app, name="rules")
app.add_typer(scenario_app, name="scenario")
app.add_typer(schema_app, name="schema")

BacklogOption = Annotated[
    Path, typer.Option("--backlog", help="Backlog YAML file.", dir_okay=False)
]
MappingsOption = Annotated[
    Path,
    typer.Option("--mappings", help="Directory of catalogue YAML files.", file_okay=False),
]


app.callback()(global_options)


@app.command("version")
def version() -> None:
    """Print the installed AgentWatch version.

    Example:
        agentwatch version
    """
    typer.echo(f"agentwatch {__version__}")


def _fail_on_expected_errors() -> AbstractContextManager[None]:
    """Turn known domain errors into a logged message and exit code 1."""
    return fail_on(_EXPECTED_ERRORS)


def _load(backlog: Path, mappings: Path) -> tuple[tuple[Rule, ...], Catalog]:
    catalog = Catalog.from_directory(mappings)
    return load_backlog(backlog, catalog), catalog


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
    write_or_check(out, page, check=check, regenerate="agentwatch backlog docs")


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
    write_or_check(out, text, check=False, regenerate="agentwatch backlog issues")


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
    write_or_check(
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


def _build_engine(
    settings: Settings, mcp_config: list[Path], *, snapshot: bool, seed: Path | None = None
) -> LineageEngine:
    signatures = load_signatures(settings.signatures or default_signatures_path())
    paths = [p for p in mcp_config if p != Path("auto")]
    if Path("auto") in mcp_config:
        paths += discover_config_files(Path.home())
    servers = load_servers(paths)
    engine = LineageEngine(signatures, servers, max_processes=settings.max_processes)
    if seed is not None:
        engine.seed(load_images(seed))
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
    seed: Annotated[
        Path | None,
        typer.Option(
            "--seed",
            help="Seed lineage from a saved snapshot (`agentwatch snapshot --out`).",
            dir_okay=False,
        ),
    ] = None,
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

        agentwatch collect --source strace -i trace.log --seed processes.ndjson
    """
    settings = Settings()
    if signatures is not None:
        settings = settings.model_copy(update={"signatures": signatures})
    host = HostContext(name=settings.host_name or socket.gethostname(), resolve_user=_user_name)
    with _fail_on_expected_errors(), ExitStack() as stack:
        engine = _build_engine(settings, mcp_config or [], snapshot=snapshot, seed=seed)
        collector = Collector(source, engine, host, keep_all=keep_all, strict=strict)
        reader = _open_stream(stack, input_path, "r", sys.stdin)
        writer = _open_stream(stack, out, "w", sys.stdout)
        try:
            collector.run(bounded_lines(reader, settings.max_line_chars), writer)
        finally:
            _log_stats(collector.stats, out)


@app.command("snapshot")
def snapshot_command(
    out: Annotated[
        Path, typer.Option("--out", "-o", help="Seed file to write; '-' writes stdout.")
    ] = STDIO,
    pid: Annotated[
        int | None,
        typer.Option("--pid", help="Save only this process and its ancestors.", min=1),
    ] = None,
) -> None:
    """Save the running processes for `agentwatch collect --seed`.

    Take it when a capture starts, so a capture collected later can still
    attribute events to an agent that was already running.

    Examples:
        agentwatch snapshot --out processes.ndjson

        agentwatch snapshot --pid 4242 --out agent.ndjson
    """
    images = take_snapshot() if pid is None else process_chain(pid)
    if pid is not None and not images:
        logger.error("process %d cannot be read", pid)
        raise typer.Exit(code=1)
    with _fail_on_expected_errors(), ExitStack() as stack:
        _open_stream(stack, out, "w", sys.stdout).write(dump_images(images))
    logger.info("saved %d process(es)", len(images))


@schema_app.command("export")
def schema_export(
    out: Annotated[Path, typer.Option("--out", help="Schema file to write.")] = DEFAULT_SCHEMA,
    check: CheckOption = False,
) -> None:
    """Write the JSON Schema generated from the event models.

    Example:
        agentwatch schema export --check
    """
    write_or_check(out, render_json_schema(), check=check, regenerate="agentwatch schema export")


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


def _tap_context(name: str, signatures: Signatures) -> TapContext:
    """Attribute the tap to its agent; the server (our child) inherits that lineage."""
    chain = process_chain(os.getpid())
    lineage = attribute_chain(chain, signatures)
    agent = None
    if lineage.attribution is not None:
        found = lineage.attribution
        agent = Agent(
            name=found.name,
            session_id=found.session_id,
            depth=found.depth + 1,
            root_pid=found.root_pid,
            mcp_server=name,
        )
    return TapContext(server=name, host=current_host(), user=current_user(), agent=agent)


def _with_process(context: TapContext, pid: int, command: list[str]) -> TapContext:
    """Describe the MCP server process; its arguments can hold tokens, so they are redacted."""
    chain = process_chain(pid, max_length=1)
    image = chain[0] if chain else None
    args = list(image.args) if image and image.args else command
    process = Process(
        pid=pid,
        ppid=os.getpid(),
        name=image.name if image else Path(command[0]).name,
        executable=image.executable if image else command[0],
        args=[redact(arg) for arg in args],
        command_line=redact(shlex.join(args)),
        start=image.start_time if image else None,
    )
    return replace(context, process=process)


@app.command(
    "tap",
    context_settings={"allow_interspersed_args": False},
)
def tap(
    name: Annotated[
        str, typer.Option("--name", help="Server name from the agent's MCP config.", min=1)
    ],
    command: Annotated[
        list[str], typer.Argument(help="The MCP server command and its arguments, after --.")
    ],
    out: Annotated[
        Path | None,
        typer.Option(
            "--out", help="MCP event log to append to.", show_default="~/.agentwatch/mcp.ndjson"
        ),
    ] = None,
    state: Annotated[
        Path | None,
        typer.Option(
            "--state",
            help="SQLite file of first-seen tool definitions (rug-pull detection).",
            show_default="~/.agentwatch/mcp-tools.sqlite",
        ),
    ] = None,
    signatures: SignaturesOption = None,
) -> None:
    """Run an MCP server behind a logging proxy (stdio transport).

    In the agent's MCP config, put the tap in front of the server's command.
    Messages are forwarded unchanged; events go to --out. Diagnostics go to
    stderr, which the agent shows as the server's log. The exit code is the
    server's.

    Example (Claude Code .mcp.json):
        "command": "/path/to/agentwatch/.venv/bin/agentwatch",
        "args": ["tap", "--name", "github", "--",
                 "npx", "-y", "@modelcontextprotocol/server-github"]
    """
    with _fail_on_expected_errors(), ExitStack() as stack:
        context = _tap_context(name, load_signatures(signatures or default_signatures_path()))
        store = stack.enter_context(ToolStore(state or default_path("mcp-tools.sqlite")))
        log = stack.enter_context(EventLog(out or default_path("mcp.ndjson")))
        tracker = McpTracker(context, store)

        def on_start(pid: int) -> None:
            tracker.context = _with_process(tracker.context, pid, command)

        proxy = Tap(command, tracker, log, TapOptions(on_start=on_start))
        try:
            status = proxy.run(sys.stdin.buffer, sys.stdout.buffer)
        finally:
            stats = proxy.stats
            logger.info(
                "mcp-tap finished: %d lines forwarded, %d events written, %d unparsed, "
                "%d oversized, %d not logged",
                stats.lines,
                stats.events,
                stats.unparsed,
                stats.oversized,
                stats.log_errors,
                extra=vars(stats),
            )
    raise typer.Exit(code=status)
