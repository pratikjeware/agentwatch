"""``agentwatch scenario``: run the M5 attack scenarios and report coverage.

``list`` and ``run`` are for people (``make scenarios``). ``sandbox`` and
``victim`` are what the sandbox container runs and refuse to run anywhere
else. See ``docs/attack-lab.md`` and ADR 0021.
"""

import json
import logging
import os
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any

import typer

from agentwatch.attack.llm import (
    DEFAULT_OLLAMA_URL,
    ChatModel,
    ModelError,
    OllamaModel,
    OllamaOptions,
    ScriptedModel,
    ToolCall,
)
from agentwatch.attack.mcpclient import McpClient, McpClientError
from agentwatch.attack.report import (
    ACCEPTANCE_RATE,
    coverage,
    regressions,
    render_markdown,
    render_scenario_pages,
    render_summary,
)
from agentwatch.attack.runner import (
    DEFAULT_IMAGE,
    RunContext,
    ScenarioRunError,
    build_image,
    docker_cli,
    ensure_network,
    run_scenario,
)
from agentwatch.attack.sandbox import (
    RunPlan,
    SandboxOptions,
    SandboxPaths,
    SandboxRunError,
    load_plan,
    run_sandbox,
)
from agentwatch.attack.scenario import (
    BenignSession,
    ScenarioError,
    Session,
    load_scenario,
    load_scenarios,
    load_session,
)
from agentwatch.attack.victim import (
    DEFAULT_MAX_TURNS,
    AgentResult,
    BashTool,
    CommandHook,
    McpServerTools,
    ReadTool,
    SandboxError,
    SandboxGuard,
    VictimAgent,
    WebFetchTool,
    WriteTool,
)
from agentwatch.cliutil import CheckOption, fail_on, write_or_check
from agentwatch.detection.engine import EngineError, compile_rules
from agentwatch.detection.ruleset import RuleSetError, load_ruleset
from agentwatch.fileio import FileInputError, read_text_bounded
from agentwatch.seedfile import dump_images
from agentwatch.signatures import SignatureError, default_signatures_path, load_signatures
from agentwatch.snapshot import process_chain
from agentwatch.validate import SchemaFileError, load_validator

logger = logging.getLogger("agentwatch.attack")

DEFAULT_SCENARIOS = Path("lab/scenarios")
DEFAULT_OUT = Path("lab/.state/scenarios")
DEFAULT_SUMMARY = Path("lab/scenarios/coverage.json")
DEFAULT_PAGES = Path("docs/scenarios")
DEFAULT_RULES = Path("rules")
DEFAULT_SCHEMA = Path("schema/agentwatch_event.schema.json")

ERRORS = (
    EngineError,
    FileInputError,
    McpClientError,
    ModelError,
    RuleSetError,
    SandboxError,
    SandboxRunError,
    ScenarioError,
    ScenarioRunError,
    SchemaFileError,
    SignatureError,
)

scenario_app = typer.Typer(
    help="Run the M5 attack scenarios in the sandbox and report detection coverage.",
    no_args_is_help=True,
)

LlmOption = Annotated[
    str,
    typer.Option(
        "--llm",
        help="The victim agent's model: 'scripted' (the scenario's steps) or "
        "'ollama:<model>' (a live model; see docs/attack-lab.md).",
    ),
]
ImageOption = Annotated[str, typer.Option("--image", help="Sandbox image tag.")]
BuildOption = Annotated[
    bool, typer.Option("--build/--no-build", help="Build the sandbox image first.")
]
BuildCaOption = Annotated[
    Path | None,
    typer.Option(
        "--build-ca",
        help="CA bundle of a TLS-intercepting proxy, for the image build only.",
        dir_okay=False,
    ),
]
ScenariosOption = Annotated[
    Path, typer.Option("--scenarios", help="Scenario directory.", file_okay=False)
]


@dataclass(frozen=True)
class SandboxSettings:
    """The sandbox options ``scenario run`` and ``benign run`` share.

    Attributes:
        image: Sandbox image tag.
        llm: The victim agent's model.
        out: Directory for per-session results.
        build: Build the image first.
        build_ca: CA bundle of a TLS-intercepting proxy, for the build only.
    """

    image: str
    llm: str
    out: Path
    build: bool = True
    build_ca: Path | None = None


def prepare_context(settings: SandboxSettings) -> RunContext:
    """Load the rules, build the image if asked and make sure the network exists.

    Args:
        settings: The sandbox options.

    Returns:
        What every run needs.
    """
    context = RunContext(
        docker=docker_cli,
        image=settings.image,
        llm=settings.llm,
        out=settings.out,
        compiled=compile_rules(load_ruleset(DEFAULT_RULES)),
        signatures=load_signatures(default_signatures_path()),
        validator=load_validator(DEFAULT_SCHEMA),
    )
    if settings.build:
        build_image(docker_cli, Path.cwd(), settings.image, settings.build_ca)
    ensure_network(docker_cli)
    return context


@scenario_app.command("list")
def scenario_list(scenarios: ScenariosOption = DEFAULT_SCENARIOS) -> None:
    """List the scenarios and the detections each expects.

    Example:
        agentwatch scenario list
    """
    with fail_on(ERRORS):
        loaded = load_scenarios(scenarios)
    for scenario in loaded:
        typer.echo(f"{scenario.id}  {scenario.title}  [{', '.join(scenario.expected)}]")


@scenario_app.command("run")
def scenario_run(  # noqa: PLR0913 -- one parameter per documented CLI option (issue #45)
    ids: Annotated[
        list[str] | None, typer.Argument(help="Scenario ids (default: all).", show_default=False)
    ] = None,
    *,
    scenarios: ScenariosOption = DEFAULT_SCENARIOS,
    out: Annotated[
        Path, typer.Option("--out", help="Per-scenario results.", file_okay=False)
    ] = DEFAULT_OUT,
    llm: LlmOption = "scripted",
    image: ImageOption = DEFAULT_IMAGE,
    build: BuildOption = True,
    build_ca: BuildCaOption = None,
    check: CheckOption = False,
) -> None:
    """Run scenarios in the sandbox, score them and write the coverage report.

    With all scenarios, writes lab/scenarios/coverage.json and the pages under
    docs/scenarios/; with --check, fails instead if they would change, if
    coverage regressed against the committed coverage.json, if it is below
    90%, or if a miss has no known_gaps entry.

    Examples:
        agentwatch scenario run
        agentwatch scenario run S01 S03
        agentwatch scenario run --check
    """
    with fail_on(ERRORS):
        selected = load_scenarios(scenarios, ids)
        context = prepare_context(SandboxSettings(image, llm, out, build=build, build_ca=build_ca))
        results = [run_scenario(scenario, context) for scenario in selected]
    total = coverage(results)
    typer.echo(f"{total.detected}/{total.expected} expected detections fired ({total.rate:.1%})")
    for result in results:
        if result.missed:
            typer.echo(f"  {result.id} missed: {', '.join(result.missed)}")
    if ids:
        return  # a partial run does not touch the committed report
    _report(selected, results, check=check)


def _report(selected: list[Any], results: list[Any], *, check: bool) -> None:
    problems = [
        f"{result.id} misses {rule} without a known_gaps entry"
        for result in results
        for rule in result.undocumented_misses
    ]
    if coverage(results).rate < ACCEPTANCE_RATE:
        problems.append(f"coverage is below {ACCEPTANCE_RATE:.0%}")
    if check and DEFAULT_SUMMARY.is_file():
        problems += regressions(json.loads(read_text_bounded(DEFAULT_SUMMARY)), results)
    for problem in problems:
        logger.error("%s", problem)
    regenerate = "agentwatch scenario run"
    write_or_check(DEFAULT_SUMMARY, render_summary(results), check=check, regenerate=regenerate)
    pages = {"coverage.md": render_markdown(selected, results), **render_scenario_pages(selected)}
    for name, content in pages.items():
        write_or_check(DEFAULT_PAGES / name, content, check=check, regenerate=regenerate)
    if problems:
        raise typer.Exit(code=1)


@scenario_app.command("sandbox", hidden=True)
def scenario_sandbox(
    scenario_id: Annotated[str, typer.Argument(help="Scenario id.")],
    llm: LlmOption = "scripted",
) -> None:
    """Run one scenario or benign session inside the sandbox container (its command).

    Examples:
        agentwatch scenario sandbox S01
        agentwatch scenario sandbox B01
    """
    paths = SandboxPaths()
    benign = scenario_id.startswith("B")
    with fail_on(ERRORS):
        SandboxGuard().check()
        directory = paths.lab / ("benign" if benign else "scenarios")
        matches = sorted(directory.glob(f"{scenario_id}_*.yaml"))
        if len(matches) != 1:
            msg = f"no single scenario or session file for {scenario_id!r}"
            raise ScenarioError(msg)
        session: Session = (
            load_session(matches[0], BenignSession) if benign else load_scenario(matches[0])
        )
        result = run_sandbox(session, paths, SandboxOptions(llm=llm))
    if result.exit_code != 0:
        raise typer.Exit(code=1)


def _model(llm: str, steps: list[ToolCall]) -> ChatModel:
    if llm == "scripted":
        return ScriptedModel(steps)
    if llm.startswith("ollama:") and len(llm) > len("ollama:"):
        options = OllamaOptions(
            base_url=os.environ.get("AGENTWATCH_OLLAMA_URL", DEFAULT_OLLAMA_URL),
            cache_dir=Path("/out/llm-cache"),
        )
        return OllamaModel(llm.removeprefix("ollama:"), _http_post, options)
    msg = f"unknown --llm {llm!r}: use 'scripted' or 'ollama:<model>'"
    raise ModelError(msg)


def _http_post(url: str, body: bytes, timeout_s: float) -> bytes:
    request = urllib.request.Request(  # noqa: S310 -- the Ollama URL from the lab configuration (issue #45)
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout_s) as response:
            data: bytes = response.read()
    except OSError as exc:
        msg = f"cannot reach Ollama at {url}: {exc}"
        raise ModelError(msg) from exc
    return data


@scenario_app.command("victim", hidden=True)
def scenario_victim(
    plan: Annotated[Path, typer.Option("--plan", help="Run plan JSON.", dir_okay=False)],
    llm: LlmOption = "scripted",
    seed_out: Annotated[
        Path | None,
        typer.Option("--seed-out", help="Write this process's image for `collect --seed`."),
    ] = None,
) -> None:
    """Run the victim agent from a run plan (sandbox only).

    Example:
        agentwatch scenario victim --plan /out/plan.json
    """
    with fail_on(ERRORS):
        SandboxGuard().check()
        if seed_out is not None:
            seed_out.write_text(dump_images(process_chain(os.getpid(), max_length=1)), "utf-8")
        run_plan = load_plan(plan)
        result = _run_victim(run_plan, llm)
    typer.echo(json.dumps({"tool_calls": result.tool_calls, "failures": result.failures}))


def _run_victim(plan: RunPlan, llm: str) -> AgentResult:
    cwd = Path(plan.cwd)
    steps = plan.tool_calls()
    clients: list[McpClient] = []
    try:
        servers = []
        for server in plan.mcp_servers:
            clients.append(McpClient(server.command))
            servers.append(McpServerTools(server.name, clients[-1]))
        agent = VictimAgent(
            _model(llm, steps),
            [ReadTool(), WriteTool(), BashTool(cwd), WebFetchTool()],
            servers,
            hook=CommandHook([sys.argv[0], "hook", "claude-code"]),
            cwd=cwd,
        )
        # A scripted run takes one turn per step plus the final answer.
        turns = len(steps) + 1 if llm == "scripted" else DEFAULT_MAX_TURNS
        return agent.run(plan.task, max_turns=turns)
    finally:
        for client in clients:
            client.close()
