"""``agentwatch rules`` and ``agentwatch analytics`` (milestones M4 and M6).

* ``rules validate``: metadata checks on top of ``sigma check`` (ADR 0018).
* ``rules test``: run every positive and negative test log.
* ``rules scan``: run every detection over event files and print alerts.
* ``rules noise``: replay benign sessions and rank rules by false positives (M6).
* ``rules monitors``: generate the OpenSearch Alerting monitors (ADR 0019).
* ``rules docs``: generate the per-rule reference pages.
* ``rules coverage``: generate the ATT&CK and ATLAS Navigator layers and coverage page (M7).
* ``analytics run``: run the scheduled first-seen analytics (ADR 0020).

See ``docs/usage.md`` for examples and expected output.
"""

import json
import logging
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any

import typer

from agentwatch.backlog import BacklogError, load_backlog
from agentwatch.catalog import Catalog, CatalogError, Framework
from agentwatch.cliutil import CheckOption, fail_on, write_or_check
from agentwatch.detection.analytics import (
    ANALYTICS,
    AnalyticsError,
    Finding,
    Windows,
    event_time,
    run_first_seen,
    search_events,
)
from agentwatch.detection.coverage import (
    ATLAS_LAYER_FILE,
    LAYER_FILE,
    CoverageError,
    atlas_layer,
    attack_layer,
    build_coverage,
    load_scenario_hits,
    render_layer,
    render_page,
)
from agentwatch.detection.docs import (
    DocsError,
    DocsInput,
    readme_table,
    render_pages,
    rule_status,
    update_nav,
    update_readme,
)
from agentwatch.detection.engine import EngineError, compile_rules, evaluate
from agentwatch.detection.monitors import MonitorError, build_monitors, render_monitor
from agentwatch.detection.noise import (
    event_hours,
    fired_rules,
    over_budget,
    render_table,
    rule_catalogue,
    tally,
)
from agentwatch.detection.ruleset import (
    DETECTION_NAME,
    CheckContext,
    RuleSet,
    RuleSetError,
    check_ruleset,
    load_ruleset,
)
from agentwatch.detection.testcases import (
    MAX_EVENT_FILE_BYTES,
    Report,
    discover,
    load_case_events,
    run_all,
)
from agentwatch.fileio import FileInputError, read_text_bounded
from agentwatch.lab.cli import admin_client
from agentwatch.lab.client import ApiClient, LabHttpError
from agentwatch.lab.init import LabInitError
from agentwatch.lab.mapping import MappingError, build_mappings, leaf_fields
from agentwatch.validate import SchemaFileError, load_validator

logger = logging.getLogger("agentwatch.rules")

DEFAULT_RULES = Path("rules")
DEFAULT_LOGS = Path("tests/logs")
DEFAULT_BACKLOG = Path("backlog/rules.yaml")
DEFAULT_MAPPINGS = Path("mappings")
DEFAULT_SCHEMA = Path("schema/agentwatch_event.schema.json")
DEFAULT_MONITORS = Path("lab/monitors")
DEFAULT_DOCS = Path("docs/rules")
DEFAULT_MKDOCS = Path("mkdocs.yml")
DEFAULT_README = Path("README.md")
DEFAULT_LAB_DIR = Path("lab")
DEFAULT_COVERAGE = Path("docs/coverage")
DEFAULT_SCENARIO_SUMMARY = Path("lab/scenarios/coverage.json")
DURATION = re.compile(r"^(?P<count>\d+)(?P<unit>[smhd])$")
UNITS = {"s": "seconds", "m": "minutes", "h": "hours", "d": "days"}

_ERRORS = (
    AnalyticsError,
    BacklogError,
    CatalogError,
    CoverageError,
    DocsError,
    EngineError,
    FileInputError,
    LabHttpError,
    LabInitError,
    MappingError,
    MonitorError,
    RuleSetError,
    SchemaFileError,
)

rules_app = typer.Typer(
    help="Validate, test, convert and document the Sigma rules.", no_args_is_help=True
)
analytics_app = typer.Typer(help="Run the scheduled first-seen analytics.", no_args_is_help=True)

RulesOption = Annotated[Path, typer.Option("--rules", help="Rules directory.", file_okay=False)]
LogsOption = Annotated[Path, typer.Option("--logs", help="Test log directory.", file_okay=False)]
SchemaOption = Annotated[
    Path, typer.Option("--schema", help="Event JSON Schema file.", dir_okay=False)
]
BacklogOption = Annotated[
    Path, typer.Option("--backlog", help="Backlog YAML file.", dir_okay=False)
]
MappingsOption = Annotated[
    Path, typer.Option("--mappings", help="Directory of catalogue YAML files.", file_okay=False)
]


def schema_fields(schema_path: Path) -> frozenset[str]:
    """Return the dotted leaf fields of the event schema.

    Args:
        schema_path: The event JSON Schema.

    Returns:
        Field paths such as ``process.command_line`` (sub-fields like
        ``.text`` included, so rules may target them).

    Raises:
        SchemaFileError: If the schema is not JSON.
    """
    try:
        schema = json.loads(read_text_bounded(schema_path))
    except json.JSONDecodeError as exc:
        msg = f"{schema_path}: not JSON: {exc}"
        raise SchemaFileError(msg) from exc
    return frozenset(path for path, _ in leaf_fields(build_mappings(schema)))


def _check(rules: Path, backlog: Path, mappings: Path, schema: Path) -> RuleSet:
    catalog = Catalog.from_directory(mappings)
    entries = {rule.id: rule for rule in load_backlog(backlog, catalog)}
    ruleset = load_ruleset(rules)
    context = CheckContext(entries, catalog, schema_fields(schema), frozenset(ANALYTICS))
    problems = check_ruleset(ruleset, context)
    if problems:
        msg = f"{rules}: {len(problems)} problem(s):\n" + "\n".join(f"- {p}" for p in problems)
        raise RuleSetError(msg)
    return ruleset


@rules_app.command("validate")
def rules_validate(
    rules: RulesOption = DEFAULT_RULES,
    backlog: BacklogOption = DEFAULT_BACKLOG,
    mappings: MappingsOption = DEFAULT_MAPPINGS,
    schema: SchemaOption = DEFAULT_SCHEMA,
) -> None:
    """Check rule metadata against the backlog, the catalogue and the event schema.

    Run `sigma check` for Sigma syntax; this adds AgentWatch's own rules:
    names, levels, tags, directories, known fields and backlog coverage.

    Example:
        agentwatch rules validate
    """
    with fail_on(_ERRORS):
        ruleset = _check(rules, backlog, mappings, schema)
    detections = len(ruleset.detections())
    typer.echo(
        f"OK: {len(ruleset.rules)} rule documents ({detections} detections, "
        f"{len(ruleset.base_rules())} base rules) and {len(ANALYTICS)} analytics"
    )


def _print_report(report: Report) -> None:
    for problem in report.missing:
        logger.error("%s", problem)
    for result in report.results:
        if not result.passed:
            reason = result.error or f"{result.hits} alert(s)"
            logger.error("FAIL %s (%s): %s", result.case.path, result.case.expectation, reason)
    passed = sum(1 for result in report.results if result.passed)
    rules = len({result.case.rule for result in report.results})
    typer.echo(f"{passed}/{len(report.results)} test logs passed for {rules} rules and analytics")


@rules_app.command("test")
def rules_test(
    rules: RulesOption = DEFAULT_RULES,
    logs: LogsOption = DEFAULT_LOGS,
    schema: SchemaOption = DEFAULT_SCHEMA,
) -> None:
    """Run every positive and negative test log through its rule.

    Fails if a log gives the wrong result, an event is not valid against the
    schema, or a rule or analytic lacks a positive or a negative log.

    Example:
        agentwatch rules test
    """
    with fail_on(_ERRORS):
        compiled = compile_rules(load_ruleset(rules))
        report = run_all(logs, compiled, load_validator(schema))
    _print_report(report)
    if not report.ok:
        raise typer.Exit(code=1)


@rules_app.command("scan")
def rules_scan(
    files: Annotated[list[Path], typer.Argument(help="NDJSON event files.", dir_okay=False)],
    rules: RulesOption = DEFAULT_RULES,
    schema: SchemaOption = DEFAULT_SCHEMA,
) -> None:
    """Run every detection over event files and print one JSON alert per line.

    The files are evaluated together, in the order given, so correlations
    can span them. Scheduled analytics are run by `agentwatch analytics run`.

    Example:
        agentwatch rules scan ~/.agentwatch/hooks.ndjson
    """
    with fail_on(_ERRORS):
        ruleset = load_ruleset(rules)
        compiled = compile_rules(ruleset)
        validator = load_validator(schema)
        events = [
            event
            for path in files
            for event in load_case_events(path, validator, MAX_EVENT_FILE_BYTES)
        ]
        names = [name for name in compiled if DETECTION_NAME.match(name)]
        detections = evaluate(compiled, events, names)
    for detection in detections:
        rule = compiled[detection.rule]
        alert: dict[str, Any] = {
            "rule": rule.name,
            "title": rule.title,
            "level": rule.level,
            "group": dict(detection.group),
            "events": [events[i] for i in detection.events],
        }
        typer.echo(json.dumps(alert, separators=(",", ":"), ensure_ascii=False))
    logger.info("%d alert(s) from %d events", len(detections), len(events))


@rules_app.command("noise")
def rules_noise(
    sessions: Annotated[
        list[Path],
        typer.Argument(help="Benign sessions: NDJSON event files, or directories of them."),
    ],
    rules: RulesOption = DEFAULT_RULES,
    schema: SchemaOption = DEFAULT_SCHEMA,
) -> None:
    """Replay benign sessions through every rule and print the noise table.

    Each argument is one session of agent activity that should raise no
    alert: an NDJSON event file, or a directory whose *.ndjson files (the
    collector's events, hooks.ndjson, mcp.ndjson of one working day) are
    merged in time order so correlations can span them. Every detection and
    analytic runs over each session; the table lists rules by false
    positives, noisiest first, with their rate per eight hours of recorded
    time. Exits 1 if a high or critical rule raises more than one false
    positive per eight hours (the README M6 bar; ADR 0023).

    Examples:
        agentwatch rules noise recordings/day1 recordings/day2
        agentwatch rules noise hooks.ndjson
    """
    with fail_on(_ERRORS):
        compiled = compile_rules(load_ruleset(rules))
        validator = load_validator(schema)
        fired: dict[str, dict[str, int]] = {}
        hours = 0.0
        for session in sessions:
            events = sorted(
                (
                    event
                    for path in _session_files(session)
                    for event in load_case_events(path, validator, MAX_EVENT_FILE_BYTES)
                ),
                key=event_time,
            )
            fired[str(session)] = fired_rules(compiled, events)
            hours += event_hours(events)
        noise = tally(fired, rule_catalogue(compiled))
    typer.echo(render_table(noise, hours))
    logger.info("%d session(s), %.2f h of events", len(sessions), hours)
    problems = over_budget(noise, hours)
    for problem in problems:
        logger.error("%s", problem)
    if problems:
        raise typer.Exit(code=1)


def _session_files(session: Path) -> list[Path]:
    if not session.is_dir():
        return [session]
    # An empty file is a log nothing wrote to that day (no MCP use, say).
    files = sorted(path for path in session.glob("*.ndjson") if path.stat().st_size)
    if not files:
        msg = f"{session}: no *.ndjson event files"
        raise FileInputError(msg)
    return files


def _write_monitors(out_dir: Path, monitors: dict[str, dict[str, Any]], *, check: bool) -> None:
    expected = {f"{name}.json" for name in monitors}
    stale = sorted(p.name for p in out_dir.glob("*.json") if p.name not in expected)
    if stale and check:
        logger.error("%s has monitors for no rule: %s", out_dir, ", ".join(stale))
        raise typer.Exit(code=1)
    for name in stale:
        (out_dir / name).unlink()
        logger.info("removed %s", out_dir / name)
    for name, monitor in monitors.items():
        write_or_check(
            out_dir / f"{name}.json",
            render_monitor(monitor),
            check=check,
            regenerate="agentwatch rules monitors",
        )


@rules_app.command("monitors")
def rules_monitors(
    rules: RulesOption = DEFAULT_RULES,
    out: Annotated[
        Path, typer.Option("--out", help="Directory for the monitor files.", file_okay=False)
    ] = DEFAULT_MONITORS,
    check: CheckOption = False,
) -> None:
    """Generate an OpenSearch Alerting monitor for every correlation rule.

    `agentwatch lab setup` installs the files from lab/monitors/.

    Example:
        agentwatch rules monitors --check
    """
    with fail_on(_ERRORS):
        monitors = build_monitors(load_ruleset(rules))
    _write_monitors(out, monitors, check=check)


@rules_app.command("docs")
def rules_docs(  # noqa: PLR0913 -- one parameter per documented CLI option
    *,
    rules: RulesOption = DEFAULT_RULES,
    logs: LogsOption = DEFAULT_LOGS,
    backlog: BacklogOption = DEFAULT_BACKLOG,
    mappings: MappingsOption = DEFAULT_MAPPINGS,
    out: Annotated[
        Path, typer.Option("--out", help="Directory for the pages.", file_okay=False)
    ] = DEFAULT_DOCS,
    mkdocs: Annotated[
        Path, typer.Option("--mkdocs", help="MkDocs configuration to update.", dir_okay=False)
    ] = DEFAULT_MKDOCS,
    readme: Annotated[
        Path, typer.Option("--readme", help="README whose rule table to update.", dir_okay=False)
    ] = DEFAULT_README,
    check: CheckOption = False,
) -> None:
    """Generate docs/rules/: one reference page per backlog entry and an index.

    Also updates the rule pages in the mkdocs.yml navigation and the rule
    table in README.md.

    Example:
        agentwatch rules docs --check
    """
    with fail_on(_ERRORS):
        catalog = Catalog.from_directory(mappings)
        entries = load_backlog(backlog, catalog)
        cases, _ = discover(logs)
        data = DocsInput(entries, load_ruleset(rules), catalog, cases)
        pages = render_pages(data)
        nav = update_nav(read_text_bounded(mkdocs), list(pages))
        readme_text = update_readme(read_text_bounded(readme), readme_table(data))
    for name, content in pages.items():
        write_or_check(out / name, content, check=check, regenerate="agentwatch rules docs")
    write_or_check(mkdocs, nav, check=check, regenerate="agentwatch rules docs")
    write_or_check(readme, readme_text, check=check, regenerate="agentwatch rules docs")


@rules_app.command("coverage")
def rules_coverage(  # noqa: PLR0913 -- one parameter per documented CLI option
    *,
    rules: RulesOption = DEFAULT_RULES,
    backlog: BacklogOption = DEFAULT_BACKLOG,
    mappings: MappingsOption = DEFAULT_MAPPINGS,
    scenarios: Annotated[
        Path,
        typer.Option(
            "--scenarios", help="Scenario summary from `agentwatch scenario run`.", dir_okay=False
        ),
    ] = DEFAULT_SCENARIO_SUMMARY,
    out: Annotated[
        Path, typer.Option("--out", help="Directory for the layers and page.", file_okay=False)
    ] = DEFAULT_COVERAGE,
    check: CheckOption = False,
) -> None:
    """Generate the ATT&CK and ATLAS Navigator layers and the coverage page.

    Writes attack-layer.json, atlas-layer.json and index.md (ATT&CK, ATLAS and
    OWASP tables) under --out.

    Example:
        agentwatch rules coverage --check
    """
    with fail_on(_ERRORS):
        catalog = Catalog.from_directory(mappings)
        entries = load_backlog(backlog, catalog)
        by_name = load_ruleset(rules).by_name()
        statuses = {entry.id: rule_status(entry, by_name) for entry in entries}
        coverage = build_coverage(entries, statuses, load_scenario_hits(scenarios), catalog)
        files = {
            LAYER_FILE: render_layer(attack_layer(coverage.get(Framework.ATTACK, []), catalog)),
            ATLAS_LAYER_FILE: render_layer(atlas_layer(coverage.get(Framework.ATLAS, []), catalog)),
            "index.md": render_page(coverage, catalog),
        }
    for name, content in files.items():
        write_or_check(out / name, content, check=check, regenerate="agentwatch rules coverage")


def parse_duration(text: str) -> timedelta:
    """Parse ``30s``, ``15m``, ``1h`` or ``30d``.

    Args:
        text: A whole number followed by s, m, h or d.

    Returns:
        The duration.

    Raises:
        typer.BadParameter: If the text is not in that form or is zero.
    """
    match = DURATION.match(text.strip())
    if match is None or int(match["count"]) == 0:
        msg = f"{text!r} is not a duration such as 30s, 15m, 1h or 30d"
        raise typer.BadParameter(msg)
    return timedelta(**{UNITS[match["unit"]]: int(match["count"])})


def _windows(end: datetime | None, lengths: tuple[str, str], events: list[Any]) -> Windows:
    if end is None:
        end = max((event_time(e) for e in events), default=datetime.now(UTC))
    window, baseline = lengths
    return Windows.ending_at(end, parse_duration(window), parse_duration(baseline))


@analytics_app.command("run")
def analytics_run(  # noqa: PLR0913 -- one parameter per documented CLI option
    *,
    files: Annotated[
        list[Path] | None,
        typer.Argument(help="NDJSON event files; without files, read the lab's OpenSearch."),
    ] = None,
    rule: Annotated[
        list[str] | None,
        typer.Option("--rule", help="Analytic to run (repeatable); default: all."),
    ] = None,
    window: Annotated[str, typer.Option("--window", help="Detection window, e.g. 1h.")] = "1h",
    baseline: Annotated[
        str, typer.Option("--baseline", help="Baseline before the window, e.g. 30d.")
    ] = "30d",
    end: Annotated[
        datetime | None,
        typer.Option(
            "--end",
            help="End of the detection window (ISO 8601, UTC if no zone). Default: now, "
            "or the newest event when reading files.",
        ),
    ] = None,
    lab_dir: Annotated[
        Path, typer.Option("--lab-dir", help="The lab directory of the checkout.", file_okay=False)
    ] = DEFAULT_LAB_DIR,
    schema: SchemaOption = DEFAULT_SCHEMA,
) -> None:
    """Run the scheduled first-seen analytics and print one JSON finding per line.

    Schedule it (cron, launchd) every --window to cover time without gaps.

    Example:
        agentwatch analytics run --window 1h --baseline 30d
        agentwatch analytics run --rule AW-MCP-001 ~/.agentwatch/mcp-*.ndjson
    """
    names = rule or list(ANALYTICS)
    with fail_on(_ERRORS):
        unknown = [name for name in names if name not in ANALYTICS]
        if unknown:
            msg = f"unknown analytic(s) {', '.join(unknown)}; known: {', '.join(ANALYTICS)}"
            raise AnalyticsError(msg)
        when = end.replace(tzinfo=UTC) if end is not None and end.tzinfo is None else end
        if files:
            events = _file_events(files, schema)
            windows = _windows(when, (window, baseline), events)
            findings = [
                finding
                for name in names
                for finding in run_first_seen(ANALYTICS[name], events, windows)
            ]
        else:
            windows = _windows(when, (window, baseline), [])
            findings = _lab_findings(names, admin_client(lab_dir), windows)
    for finding in findings:
        typer.echo(json.dumps(finding.to_json(), separators=(",", ":"), ensure_ascii=False))
    logger.info("%d finding(s) from %s", len(findings), ", ".join(names))


def _file_events(files: list[Path], schema: Path) -> list[dict[str, Any]]:
    validator = load_validator(schema)
    return [
        event for path in files for event in load_case_events(path, validator, MAX_EVENT_FILE_BYTES)
    ]


def _lab_findings(names: list[str], client: ApiClient, windows: Windows) -> list[Finding]:
    findings: list[Finding] = []
    for name in names:
        spec = ANALYTICS[name]
        findings += run_first_seen(spec, search_events(client, spec, windows), windows)
    return findings
