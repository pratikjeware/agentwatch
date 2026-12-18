"""``agentwatch benign``: run the M6 benign sessions and report false positives.

The sessions (``lab/benign/B*.yaml``) run in the attack-lab sandbox like the
scenarios, with the scripted model; every alert they raise is a false
positive. See ``docs/benign.md`` and ADR 0023.
"""

import json
import logging
from pathlib import Path
from typing import Annotated

import typer

from agentwatch.attack.baseline import (
    problems,
    regressions,
    render_markdown,
    render_session_pages,
    render_summary,
)
from agentwatch.attack.cli import (
    ERRORS,
    BuildCaOption,
    BuildOption,
    ImageOption,
    SandboxSettings,
    prepare_context,
)
from agentwatch.attack.runner import DEFAULT_IMAGE, BenignResult, run_benign
from agentwatch.attack.scenario import BenignSession, load_benign_sessions
from agentwatch.cliutil import CheckOption, fail_on, write_or_check
from agentwatch.detection.noise import RuleNoise, rule_catalogue, tally
from agentwatch.fileio import read_text_bounded

logger = logging.getLogger("agentwatch.attack")

DEFAULT_SESSIONS = Path("lab/benign")
DEFAULT_OUT = Path("lab/.state/benign")
DEFAULT_SUMMARY = Path("lab/benign/noise.json")
DEFAULT_PAGES = Path("docs/benign")

benign_app = typer.Typer(
    help="Run the M6 benign sessions in the sandbox and report false positives.",
    no_args_is_help=True,
)

SessionsOption = Annotated[
    Path, typer.Option("--sessions", help="Benign session directory.", file_okay=False)
]


@benign_app.command("list")
def benign_list(sessions: SessionsOption = DEFAULT_SESSIONS) -> None:
    """List the benign sessions and their tool-call counts.

    Example:
        agentwatch benign list
    """
    with fail_on(ERRORS):
        loaded = load_benign_sessions(sessions)
    for session in loaded:
        calls = sum(step.repeat for step in session.steps)
        typer.echo(f"{session.id}  {session.title}  [{calls} tool calls]")


@benign_app.command("run")
def benign_run(  # noqa: PLR0913 -- one parameter per documented CLI option (issue #45)
    ids: Annotated[
        list[str] | None, typer.Argument(help="Session ids (default: all).", show_default=False)
    ] = None,
    *,
    sessions: SessionsOption = DEFAULT_SESSIONS,
    out: Annotated[
        Path, typer.Option("--out", help="Per-session results.", file_okay=False)
    ] = DEFAULT_OUT,
    image: ImageOption = DEFAULT_IMAGE,
    build: BuildOption = True,
    build_ca: BuildCaOption = None,
    check: CheckOption = False,
) -> None:
    """Run benign sessions in the sandbox and write the noise report.

    With all sessions, writes lab/benign/noise.json and the pages under
    docs/benign/; with --check, fails instead if they would change or if a
    rule raises more false positives than the committed noise.json. Any run
    fails if a high or critical rule raises more than one false positive
    (the M6 bar) or a canary reaches the lab listener.

    Examples:
        agentwatch benign run
        agentwatch benign run B01 B02
        agentwatch benign run --check
    """
    with fail_on(ERRORS):
        selected = load_benign_sessions(sessions, ids)
        settings = SandboxSettings(image, "scripted", out, build=build, build_ca=build_ca)
        context = prepare_context(settings)
        results = [run_benign(session, context) for session in selected]
    noise = tally({result.id: result.fired for result in results}, rule_catalogue(context.compiled))
    total = sum(item.alerts for item in noise)
    severe = sum(item.alerts for item in noise if item.severe)
    typer.echo(f"{total} false positive(s) on {len(results)} benign sessions, {severe} severe")
    for item in noise:
        typer.echo(f"  {item.rule} ({item.level}): {item.alerts} in {', '.join(item.sessions)}")
    found = problems(results, noise)
    if not ids and check and DEFAULT_SUMMARY.is_file():
        found += regressions(json.loads(read_text_bounded(DEFAULT_SUMMARY)), noise)
    for problem in found:
        logger.error("%s", problem)
    if not ids:  # a partial run does not touch the committed report
        _write_report(selected, results, noise, check=check)
    if found:
        raise typer.Exit(code=1)


def _write_report(
    selected: list[BenignSession],
    results: list[BenignResult],
    noise: list[RuleNoise],
    *,
    check: bool,
) -> None:
    regenerate = "agentwatch benign run"
    summary = render_summary(results, noise)
    write_or_check(DEFAULT_SUMMARY, summary, check=check, regenerate=regenerate)
    pages = {"noise.md": render_markdown(results, noise), **render_session_pages(selected)}
    for name, content in pages.items():
        write_or_check(DEFAULT_PAGES / name, content, check=check, regenerate=regenerate)
