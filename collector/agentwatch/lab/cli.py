"""``agentwatch lab``: create, prepare and feed the M3 OpenSearch lab.

``make lab-up`` runs ``init`` and ``setup`` around ``docker compose``; the
commands also work on their own. See ``docs/lab.md`` and ``docs/usage.md``.
"""

import json
import logging
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml
from pydantic import ValidationError

from agentwatch.cliutil import CheckOption, fail_on, write_or_check
from agentwatch.fileio import FileInputError, read_text_bounded
from agentwatch.lab.client import ApiClient, LabHttpError, http_transport, tls_context
from agentwatch.lab.dashboards import DashboardError, check_fields, render_saved_objects
from agentwatch.lab.init import LabInitError, LabPaths, initialise
from agentwatch.lab.mapping import (
    MappingError,
    aggregatable_fields,
    build_mappings,
    date_fields,
    leaf_fields,
    render_index_template,
)
from agentwatch.lab.replay import ReplayError, load_files, rebase, replay, to_documents
from agentwatch.lab.settings import LabSettings, load_lab_settings
from agentwatch.lab.setup import (
    LabSetupError,
    check_cluster,
    import_saved_objects,
    index_counts,
    install_monitors,
    non_strict_indices,
    put_index_templates,
    set_default_index_pattern,
)
from agentwatch.validate import SchemaFileError, load_validator

logger = logging.getLogger("agentwatch.lab")

DEFAULT_LAB_DIR = Path("lab")
DEFAULT_SCHEMA = Path("schema/agentwatch_event.schema.json")
TEMPLATE_FILE = Path("opensearch/index-template.json")
DASHBOARDS_FILE = Path("dashboards/agentwatch-dashboards.ndjson")
MONITORS_DIR = Path("monitors")
COMPOSE_FILE = Path("docker-compose.yml")

_LAB_ERRORS = (
    DashboardError,
    FileInputError,
    LabHttpError,
    LabInitError,
    LabSetupError,
    MappingError,
    ReplayError,
    SchemaFileError,
)

lab_app = typer.Typer(
    help="Run the M3 search lab: OpenSearch, Dashboards and Vector.", no_args_is_help=True
)

LabDirOption = Annotated[
    Path, typer.Option("--lab-dir", help="The lab directory of the checkout.", file_okay=False)
]
SchemaOption = Annotated[
    Path, typer.Option("--schema", help="Event JSON Schema file.", dir_okay=False)
]


def _load_schema(path: Path) -> dict[str, Any]:
    try:
        schema: dict[str, Any] = json.loads(read_text_bounded(path))
    except json.JSONDecodeError as exc:
        msg = f"{path}: not JSON: {exc}"
        raise SchemaFileError(msg) from exc
    return schema


def _settings(lab_dir: Path) -> LabSettings:
    env_file = LabPaths(lab_dir).env_file
    try:
        return load_lab_settings(env_file)
    except ValidationError as exc:
        missing = ", ".join(str(err["loc"][0]).upper() for err in exc.errors())
        msg = f"{env_file}: missing {missing}; run `agentwatch lab init`"
        raise LabInitError(msg) from exc


def _opensearch(settings: LabSettings, lab_dir: Path, user: str) -> ApiClient:
    password = (
        settings.opensearch_admin_password
        if user == "admin"
        else settings.agentwatch_writer_password
    )
    transport = http_transport(tls_context(LabPaths(lab_dir).ca_cert))
    return ApiClient(settings.opensearch_url, user, password, transport)


def admin_client(lab_dir: Path) -> ApiClient:
    """Return an OpenSearch client for the lab's ``admin`` user.

    Args:
        lab_dir: The lab directory of the checkout.

    Returns:
        A client that verifies TLS with the lab CA.

    Raises:
        LabInitError: If ``lab/.env`` lacks the passwords.
    """
    return _opensearch(_settings(lab_dir), lab_dir, "admin")


def _dashboards(settings: LabSettings) -> ApiClient:
    return ApiClient(
        settings.dashboards_url,
        "admin",
        settings.opensearch_admin_password,
        http_transport(None),
        {"osd-xsrf": "true"},
    )


def _compose_image(lab_dir: Path, service: str) -> str:
    compose = yaml.safe_load(read_text_bounded(lab_dir / COMPOSE_FILE))
    try:
        return str(compose["services"][service]["image"])
    except (KeyError, TypeError) as exc:
        msg = f"{lab_dir / COMPOSE_FILE}: no image for service {service!r}"
        raise LabInitError(msg) from exc


@lab_app.command("init")
def lab_init(lab_dir: LabDirOption = DEFAULT_LAB_DIR) -> None:
    """Create lab/.env passwords, the lab CA and certificates, and the user file.

    Needs `openssl` and Docker. Only creates what is missing, so it is safe
    to re-run. Everything it writes is git-ignored.

    Example:
        agentwatch lab init
    """
    with fail_on(_LAB_ERRORS):
        image = _compose_image(lab_dir, "opensearch")
        notes = initialise(LabPaths(lab_dir), image)
    for note in notes:
        logger.info("%s", note)
    typer.echo("lab init: " + ("done" if notes else "nothing to do, already initialised"))


@lab_app.command("setup")
def lab_setup(lab_dir: LabDirOption = DEFAULT_LAB_DIR) -> None:
    """Install the index template, dashboards and detection monitors into a running lab.

    Run it after OpenSearch and Dashboards are healthy and before Vector
    starts; `make lab-up` does this for you.

    Example:
        agentwatch lab setup
    """
    with fail_on(_LAB_ERRORS):
        settings = _settings(lab_dir)
        opensearch = _opensearch(settings, lab_dir, "admin")
        status = check_cluster(opensearch)
        template = json.loads(read_text_bounded(lab_dir / TEMPLATE_FILE))
        put_index_templates(opensearch, template)
        stale = non_strict_indices(opensearch)
        if stale:
            msg = (
                f"indices created before the template: {', '.join(stale)}; "
                "delete them or run `make lab-reset`"
            )
            raise LabSetupError(msg)
        dashboards = _dashboards(settings)
        result = import_saved_objects(dashboards, (lab_dir / DASHBOARDS_FILE).read_bytes())
        set_default_index_pattern(dashboards)
        monitors = install_monitors(opensearch, _load_monitors(lab_dir / MONITORS_DIR))
    typer.echo(
        f"lab setup: cluster {status}, template installed, {result.imported} objects, "
        f"{monitors.created + monitors.updated} monitors"
    )


def _load_monitors(directory: Path) -> list[dict[str, Any]]:
    monitors = []
    for path in sorted(directory.glob("*.json")):
        try:
            monitors.append(json.loads(read_text_bounded(path)))
        except json.JSONDecodeError as exc:
            msg = f"{path}: not JSON: {exc}; run `agentwatch rules monitors`"
            raise LabSetupError(msg) from exc
    return monitors


@lab_app.command("replay")
def lab_replay(
    files: Annotated[list[Path], typer.Argument(help="NDJSON event files.", dir_okay=False)],
    rebase_time: Annotated[
        bool,
        typer.Option(
            "--rebase-time",
            help="Shift each file's timestamps so its newest event is now (keeps the gaps).",
        ),
    ] = False,
    lab_dir: LabDirOption = DEFAULT_LAB_DIR,
    schema: SchemaOption = DEFAULT_SCHEMA,
) -> None:
    """Validate event files and bulk-load them into the lab's OpenSearch.

    Uses the same index names and document ids as Vector, so replaying a
    file twice, or replaying a file Vector also reads, stores each event once.

    Example:
        agentwatch lab replay --rebase-time examples/claude-hooks-session.ndjson
    """
    with fail_on(_LAB_ERRORS):
        groups = load_files(files, load_validator(schema))
        if rebase_time:
            paths = date_fields(build_mappings(_load_schema(schema)))
            now = datetime.now(UTC)
            groups = [rebase(group, paths, now) for group in groups]
        lines = [line for group in groups for line in group]
        client = _opensearch(_settings(lab_dir), lab_dir, "agentwatch_writer")
        report = replay(to_documents(lines), client)
    for error in report.errors:
        logger.error("rejected %s", error)
    typer.echo(
        f"replayed {report.sent} events into {len(report.indices)} index(es): "
        f"{report.indexed} indexed, {report.failed} rejected"
    )
    if report.failed:
        raise typer.Exit(code=1)


@lab_app.command("status")
def lab_status(lab_dir: LabDirOption = DEFAULT_LAB_DIR) -> None:
    """Show cluster health and the document count of each AgentWatch index.

    Example:
        agentwatch lab status
    """
    with fail_on(_LAB_ERRORS):
        opensearch = _opensearch(_settings(lab_dir), lab_dir, "admin")
        status = check_cluster(opensearch)
        counts = index_counts(opensearch)
    typer.echo(f"cluster: {status}")
    for index, count in counts.items():
        typer.echo(f"{index}: {count} documents")
    if not counts:
        typer.echo("no AgentWatch indices yet; replay a file or start Vector")


@lab_app.command("template")
def lab_template(
    lab_dir: LabDirOption = DEFAULT_LAB_DIR,
    schema: SchemaOption = DEFAULT_SCHEMA,
    check: CheckOption = False,
) -> None:
    """Generate lab/opensearch/index-template.json from the event schema.

    Example:
        agentwatch lab template --check
    """
    with fail_on(_LAB_ERRORS):
        content = render_index_template(_load_schema(schema))
    write_or_check(
        lab_dir / TEMPLATE_FILE, content, check=check, regenerate="agentwatch lab template"
    )


@lab_app.command("dashboards")
def lab_dashboards(
    lab_dir: LabDirOption = DEFAULT_LAB_DIR,
    schema: SchemaOption = DEFAULT_SCHEMA,
    check: CheckOption = False,
) -> None:
    """Generate lab/dashboards/agentwatch-dashboards.ndjson, checking its fields.

    Fails if a panel uses a field the index template does not map, or does
    not map as aggregatable.

    Example:
        agentwatch lab dashboards --check
    """
    with fail_on(_LAB_ERRORS):
        mappings = build_mappings(_load_schema(schema))
        mapped = frozenset(path for path, _ in leaf_fields(mappings))
        check_fields(aggregatable_fields(mappings), mapped)
    write_or_check(
        lab_dir / DASHBOARDS_FILE,
        render_saved_objects(),
        check=check,
        regenerate="agentwatch lab dashboards",
    )
