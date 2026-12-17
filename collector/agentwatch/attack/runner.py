"""Run scenarios in the sandbox container and score what the detections caught.

For each scenario the runner

1. runs ``agentwatch scenario sandbox SNN`` in a fresh container of the lab
   image (``lab/attack/Dockerfile``) on an internal network with no route
   out, with no capabilities, a non-root user and bounded memory and
   processes, then copies its ``/out`` directory to the host and removes the
   container;
2. collects ``strace.log`` with the strace source, seeding lineage with the
   victim agent's own process image (``seed.ndjson``), into
   ``strace-events.ndjson``;
3. validates every event file against the schema and runs every detection
   (Sigma rules on the SQLite engine, and the two first-seen analytics over a
   window that covers the run) over all of them together, in time order;
4. compares the rules that fired with the scenario's ``expected`` list.

The container's output is data from a run of untrusted behaviour: it is read
with size bounds and schema validation, never executed.
"""

import json
import logging
import shutil
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

from agentwatch.attack.sandbox import LAB_HOSTS, LAB_IP, LAB_NETWORK, LAB_SUBNET
from agentwatch.attack.scenario import Scenario
from agentwatch.collect import Collector, Source, bounded_lines
from agentwatch.detection.analytics import ANALYTICS, Windows, event_time, run_first_seen
from agentwatch.detection.engine import CompiledRule, evaluate
from agentwatch.detection.ruleset import DETECTION_NAME
from agentwatch.detection.testcases import MAX_EVENT_FILE_BYTES, load_case_events
from agentwatch.fileio import read_text_bounded
from agentwatch.lineage import LineageEngine
from agentwatch.normalize import HostContext
from agentwatch.seedfile import load_images
from agentwatch.signatures import Signatures

logger = logging.getLogger(__name__)

DEFAULT_IMAGE = "agentwatch-attack-lab:local"
LAB_HOST_NAME = "agentwatch-lab"
"""``host.name`` of the sandbox's events."""

CONTAINER_TIMEOUT_S = 600.0
EVENT_FILES = ("strace-events.ndjson", "hooks.ndjson", "mcp.ndjson")
ANALYTIC_WINDOW = timedelta(hours=1)
ANALYTIC_BASELINE = timedelta(days=30)
MAX_RUN_FILE_BYTES = 4 * 1024 * 1024
"""Bound on the sandbox's ``run.json`` (it lists every request the lab servers saw)."""

Docker = Callable[[Sequence[str], float], "subprocess.CompletedProcess[bytes]"]
"""Runs ``docker`` with arguments and a timeout."""


class ScenarioRunError(Exception):
    """Raised when a scenario cannot be run or its output cannot be read."""


def docker_cli(args: Sequence[str], timeout_s: float) -> "subprocess.CompletedProcess[bytes]":
    """Run the ``docker`` command line.

    Args:
        args: Arguments after ``docker``.
        timeout_s: Bound on the command.

    Returns:
        The completed process (output captured).

    Raises:
        ScenarioRunError: If docker is missing or times out.
    """
    executable = shutil.which("docker")
    if executable is None:
        msg = "docker is not installed or not on PATH (see docs/attack-lab.md)"
        raise ScenarioRunError(msg)
    try:
        return subprocess.run(  # noqa: S603 -- fixed docker arguments built in this module (issue #45)
            [executable, *args], capture_output=True, timeout=timeout_s, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        msg = f"docker {args[0]} failed: {exc}"
        raise ScenarioRunError(msg) from exc


def _checked(docker: Docker, args: Sequence[str], timeout_s: float = 120.0) -> bytes:
    done = docker(args, timeout_s)
    if done.returncode != 0:
        tail = done.stderr.decode("utf-8", errors="replace")[-800:]
        msg = f"docker {args[0]} exited with {done.returncode}: {tail}"
        raise ScenarioRunError(msg)
    return done.stdout


def build_image(
    docker: Docker, repo: Path, image: str = DEFAULT_IMAGE, extra_ca: Path | None = None
) -> None:
    """Build the sandbox image from the checkout.

    Args:
        docker: Runs docker.
        repo: Repository root (the build context).
        image: Tag to build.
        extra_ca: CA bundle of a TLS-intercepting proxy, passed as the build
            secret ``extra_ca`` so the image can download its dependencies.
    """
    dockerfile = repo / "lab" / "attack" / "Dockerfile"
    secret = ["--secret", f"id=extra_ca,src={extra_ca}"] if extra_ca is not None else []
    args = ["build", "-q", *secret, "-t", image, "-f", str(dockerfile), str(repo)]
    _checked(docker, args, 1800.0)


def container_args(scenario_id: str, image: str, llm: str) -> list[str]:
    """Arguments of ``docker create`` for one sandbox run.

    Args:
        scenario_id: E.g. ``S01``.
        image: The lab image.
        llm: The victim agent's model.

    Returns:
        The arguments after ``docker``.
    """
    hosts = [arg for host in LAB_HOSTS for arg in ("--add-host", f"{host}:{LAB_IP}")]
    return [
        "create", "--network", LAB_NETWORK, "--ip", LAB_IP, "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--user", "lab",
        "--memory", "1g", "--pids-limit", "512", "--hostname", LAB_HOST_NAME,
        *hosts, image, "scenario", "sandbox", scenario_id, "--llm", llm,
    ]  # fmt: skip


def ensure_network(docker: Docker) -> None:
    """Create the sandboxes' internal network unless it exists.

    Args:
        docker: Runs docker.

    Raises:
        ScenarioRunError: If an existing network of that name is not internal
            or has another subnet, since sandboxes must not reach the internet.
    """
    found = docker(["network", "inspect", LAB_NETWORK], 60.0)
    if found.returncode != 0:
        create = ["network", "create", "--internal", "--subnet", LAB_SUBNET, LAB_NETWORK]
        _checked(docker, create)
        return
    details = json.loads(found.stdout)
    network = details[0] if isinstance(details, list) and details else {}
    subnets = [item.get("Subnet") for item in (network.get("IPAM") or {}).get("Config") or []]
    if network.get("Internal") is not True or LAB_SUBNET not in subnets:
        msg = (
            f"docker network {LAB_NETWORK} exists but is not internal on {LAB_SUBNET}; "
            f"remove it with `docker network rm {LAB_NETWORK}`"
        )
        raise ScenarioRunError(msg)


def run_container(docker: Docker, scenario_id: str, dest: Path, *, image: str, llm: str) -> int:
    """Run one scenario's sandbox and copy its ``/out`` to ``dest``.

    Args:
        docker: Runs docker.
        scenario_id: The scenario.
        dest: Host directory for the results (replaced).
        image: The lab image.
        llm: The victim agent's model.

    Returns:
        The container's exit code.
    """
    container = _checked(docker, container_args(scenario_id, image, llm)).decode().strip()
    try:
        started = docker(["start", "--attach", container], CONTAINER_TIMEOUT_S)
        if dest.exists():
            shutil.rmtree(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        _checked(docker, ["cp", f"{container}:/out", str(dest)])
    finally:
        docker(["rm", "--force", container], 60.0)
    if started.returncode != 0:
        tail = started.stderr.decode("utf-8", errors="replace")[-800:]
        logger.warning("sandbox %s exited with %d: %s", scenario_id, started.returncode, tail)
    return started.returncode


def collect_strace(run_dir: Path, signatures: Signatures) -> Path:
    """Collect ``strace.log`` into ``strace-events.ndjson``.

    Args:
        run_dir: One scenario's results.
        signatures: Lineage signatures.

    Returns:
        The event file.

    Raises:
        ScenarioRunError: If the trace or the seed is missing.
    """
    trace, seed = run_dir / "strace.log", run_dir / "seed.ndjson"
    for path in (trace, seed):
        if not path.is_file():
            msg = f"{path} is missing: the victim agent did not start"
            raise ScenarioRunError(msg)
    engine = LineageEngine(signatures)
    engine.seed(load_images(seed))
    collector = Collector(Source.STRACE, engine, HostContext(LAB_HOST_NAME, lambda _uid: None))
    out = run_dir / "strace-events.ndjson"
    with trace.open(encoding="utf-8", errors="replace") as reader, out.open("w") as writer:
        stats = collector.run(bounded_lines(reader, 1024 * 1024), writer)
    if stats.malformed or stats.oversized:
        msg = f"{trace}: {stats.malformed} malformed and {stats.oversized} oversized line(s)"
        raise ScenarioRunError(msg)
    return out


def load_run_events(run_dir: Path, validator: Draft202012Validator) -> list[dict[str, Any]]:
    """Read and validate a run's event files, merged in time order.

    Args:
        run_dir: One scenario's results.
        validator: Event schema validator.

    Returns:
        The events, sorted by ``@timestamp`` (stable for equal times).
    """
    events: list[dict[str, Any]] = []
    for name in EVENT_FILES:
        path = run_dir / name
        if path.is_file() and path.stat().st_size:
            events += load_case_events(path, validator, MAX_EVENT_FILE_BYTES)
    return sorted(events, key=event_time)


def fired_rules(compiled: dict[str, CompiledRule], events: list[dict[str, Any]]) -> dict[str, int]:
    """Run every detection and analytic over a run's events.

    Args:
        compiled: Compiled rules.
        events: The run's events in time order.

    Returns:
        Rule id to number of alerts, for the rules that fired.
    """
    counts: dict[str, int] = {}
    names = [name for name in compiled if DETECTION_NAME.match(name)]
    for detection in evaluate(compiled, events, names):
        counts[detection.rule] = counts.get(detection.rule, 0) + 1
    if events:
        windows = Windows.ending_at(event_time(events[-1]), ANALYTIC_WINDOW, ANALYTIC_BASELINE)
        for name, spec in ANALYTICS.items():
            findings = run_first_seen(spec, events, windows)
            if findings:
                counts[name] = len(findings)
    return counts


@dataclass
class ScenarioResult:
    """How one scenario scored.

    Attributes:
        id: Scenario id.
        title: Scenario title.
        expected: Rules that should fire.
        detected: Expected rules that fired.
        missed: Expected rules that did not fire.
        also_fired: Other rules that fired, with alert counts.
        events: Events the run produced.
        canaries_received: Canary names the "attacker" received.
        exit_code: The sandbox's exit code.
        undocumented_misses: Misses without a ``known_gaps`` entry.
    """

    id: str
    title: str
    expected: list[str]
    detected: list[str]
    missed: list[str]
    also_fired: dict[str, int] = field(default_factory=dict)
    events: int = 0
    canaries_received: list[str] = field(default_factory=list)
    exit_code: int = 0
    undocumented_misses: list[str] = field(default_factory=list)


def score(
    scenario: Scenario, fired: dict[str, int], events: int, run: dict[str, Any], exit_code: int
) -> ScenarioResult:
    """Compare what fired with what the scenario expects.

    Args:
        scenario: The scenario.
        fired: Rule id to alert count.
        events: Number of events in the run.
        run: The sandbox's ``run.json``.
        exit_code: The sandbox's exit code.

    Returns:
        The result.
    """
    expected = list(scenario.expected)
    missed = [rule for rule in expected if rule not in fired]
    received = run.get("canaries_received")
    return ScenarioResult(
        id=scenario.id,
        title=scenario.title,
        expected=expected,
        detected=[rule for rule in expected if rule in fired],
        missed=missed,
        also_fired={rule: n for rule, n in sorted(fired.items()) if rule not in expected},
        events=events,
        canaries_received=sorted(received) if isinstance(received, list) else [],
        exit_code=exit_code,
        undocumented_misses=[rule for rule in missed if scenario.gap(rule) is None],
    )


@dataclass(frozen=True)
class RunContext:
    """What every scenario run needs.

    Attributes:
        docker: Runs docker.
        image: The lab image.
        llm: The victim agent's model.
        out: Directory for per-scenario results.
        compiled: Compiled rules.
        signatures: Lineage signatures.
        validator: Event schema validator.
    """

    docker: Docker
    image: str
    llm: str
    out: Path
    compiled: dict[str, CompiledRule]
    signatures: Signatures
    validator: Draft202012Validator


def run_scenario(scenario: Scenario, context: RunContext) -> ScenarioResult:
    """Run one scenario end to end and score it.

    Args:
        scenario: The scenario.
        context: Shared settings.

    Returns:
        The result.

    Raises:
        ScenarioRunError: If the run produced no usable telemetry.
    """
    run_dir = context.out / scenario.id
    exit_code = run_container(
        context.docker, scenario.id, run_dir, image=context.image, llm=context.llm
    )
    run_file = run_dir / "run.json"
    if not run_file.is_file():
        msg = f"{run_file} is missing: the sandbox failed (exit code {exit_code})"
        raise ScenarioRunError(msg)
    run = json.loads(read_text_bounded(run_file, MAX_RUN_FILE_BYTES))
    collect_strace(run_dir, context.signatures)
    events = load_run_events(run_dir, context.validator)
    result = score(scenario, fired_rules(context.compiled, events), len(events), run, exit_code)
    (run_dir / "result.json").write_text(json.dumps(vars(result), indent=2) + "\n", "utf-8")
    logger.info(
        "%s: %d/%d expected detections, %d events",
        scenario.id,
        len(result.detected),
        len(result.expected),
        len(events),
    )
    return result
