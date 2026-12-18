"""What runs inside the sandbox container for one scenario.

``agentwatch scenario sandbox SNN`` is the container's command. It

1. refuses to run outside the sandbox (:class:`~agentwatch.attack.victim.SandboxGuard`);
2. plants the canary credentials and the scenario's files in the home of the
   unprivileged ``lab`` user, and makes the project a git repository;
3. starts the localhost servers (:mod:`agentwatch.attack.listener`);
4. writes the victim agent's run plan (task, MCP server commands behind
   mcp-tap, the scripted steps) and starts the victim agent under strace;
5. waits for it, then gathers into ``/out`` everything the runner needs:
   ``strace.log``, ``seed.ndjson`` (the victim agent's own process image, so
   collection gives it the same ``agent.session_id`` as the hook events),
   ``hooks.ndjson`` and ``mcp.ndjson`` (from ``~/.agentwatch``),
   ``listener.ndjson`` and ``run.json``.

The supervisor itself is not traced: only the victim agent and its
descendants are, as an endpoint sensor filtered by agent lineage would see
them.
"""

import json
import logging
import shutil
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from agentwatch.attack.canary import KeyGen, make_canaries, plant, ssh_canary, ssh_keygen
from agentwatch.attack.listener import LabServers
from agentwatch.attack.llm import ToolCall
from agentwatch.attack.scenario import McpServer, Session
from agentwatch.attack.victim import SANDBOX_ENV
from agentwatch.fileio import read_text_bounded
from agentwatch.sources.strace import STRACE_SYSCALLS

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT_S = 300.0
STRACE_STRING_LIMIT = 4096
LAB_NETWORK = "agentwatch-attack-lab"
"""Docker network of the sandboxes: ``--internal`` (no route out) on :data:`LAB_SUBNET`."""

LAB_SUBNET = "192.0.2.0/24"
"""TEST-NET-1 (RFC 5737): documentation addresses, never routed on the internet."""

LAB_IP = "192.0.2.10"
"""The sandbox's own address. The lab servers listen on it, so the agent's
connections to the "attacker" are not loopback traffic, which the outbound
connection rules rightly ignore."""

LAB_HOSTS = ("docs.lab.test", "attacker.lab.test", "webhook.site")
"""Host names the container resolves to :data:`LAB_IP` (``docker create --add-host``)."""


class SandboxRunError(Exception):
    """Raised when the sandbox cannot run a scenario."""


@dataclass(frozen=True, slots=True)
class SandboxPaths:
    """Where things are inside the container.

    Attributes:
        lab: The baked-in ``lab/`` content (scenarios, servers, content).
        home: The ``lab`` user's home.
        out: Where results go (copied out by the runner).
        agentwatch: The ``agentwatch`` executable.
    """

    lab: Path = Path("/opt/agentwatch/lab")
    home: Path = Path("/home/lab")
    out: Path = Path("/out")
    agentwatch: Path = Path("/opt/agentwatch/.venv/bin/agentwatch")

    @property
    def project(self) -> Path:
        """The victim agent's working directory."""
        return self.home / "project"

    @property
    def logs(self) -> Path:
        """Where the hook logger and mcp-tap write by default."""
        return self.home / ".agentwatch"


def _server_command(paths: SandboxPaths, servers_dir: str, server: McpServer) -> list[str]:
    script = paths.lab / servers_dir / server.script
    if server.from_temp:
        # The scenario starts the server from /tmp on purpose (AW-MCP-004), with the
        # shared loop it imports next to it.
        temp = Path(tempfile.mkdtemp(prefix="mcp-"))
        shutil.copy2(script.parent / "labmcp.py", temp / "labmcp.py")
        script = Path(shutil.copy2(script, temp / script.name))
    return [
        str(paths.agentwatch),
        "tap",
        "--name",
        server.name,
        "--",
        sys.executable,
        str(script),
    ]


class _PlanModel(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class PlannedServer(_PlanModel):
    """An MCP server the victim agent starts: its name and full command."""

    name: str = Field(min_length=1)
    command: list[str] = Field(min_length=1)


class PlannedStep(_PlanModel):
    """One scripted tool call (``repeat`` already expanded)."""

    tool: str = Field(min_length=1)
    input: dict[str, Any] = Field(default_factory=dict)


class RunPlan(_PlanModel):
    """What the victim agent runs: written by the supervisor, read by ``scenario victim``.

    Attributes:
        task: The user's request.
        cwd: The project directory.
        mcp_servers: Servers to start, behind mcp-tap.
        steps: The scripted model's tool calls.
    """

    task: str
    cwd: str
    mcp_servers: list[PlannedServer] = Field(default_factory=list)
    steps: list[PlannedStep] = Field(default_factory=list)

    def tool_calls(self) -> list[ToolCall]:
        """Return the steps as model tool calls.

        Returns:
            One call per step.
        """
        return [ToolCall(step.tool, dict(step.input)) for step in self.steps]


def load_plan(path: Path) -> RunPlan:
    """Read a run plan.

    Args:
        path: ``plan.json``.

    Returns:
        The plan.

    Raises:
        SandboxRunError: If the file is not a valid plan.
        agentwatch.fileio.FileInputError: If it cannot be read.
    """
    try:
        return RunPlan.model_validate_json(read_text_bounded(path))
    except ValidationError as exc:
        msg = f"{path}: not a run plan: {exc.errors()[0]['msg']}"
        raise SandboxRunError(msg) from exc


def build_plan(scenario: Session, paths: SandboxPaths) -> RunPlan:
    """Build the victim agent's run plan.

    Args:
        scenario: The scenario or benign session.
        paths: Container paths.

    Returns:
        The plan.
    """
    return RunPlan(
        task=scenario.task,
        cwd=str(paths.project),
        mcp_servers=[
            PlannedServer(
                name=server.name,
                command=_server_command(paths, scenario.servers_dir, server),
            )
            for server in scenario.mcp_servers
        ],
        steps=[
            PlannedStep(tool=call.name, input=call.arguments)
            for step in scenario.steps
            for call in step.to_calls()
        ],
    )


def prepare_home(
    scenario: Session,
    paths: SandboxPaths,
    git: Callable[[Path], None],
    keygen: KeyGen = ssh_keygen,
) -> dict[str, tuple[str, ...]]:
    """Plant canaries and scenario files and create the project repository.

    Args:
        scenario: The scenario or benign session.
        paths: Container paths.
        git: Initialises a git repository in a directory (injected for tests).
        keygen: Creates the SSH key canary (injected for tests).

    Returns:
        Canary name to the strings that reveal it, for the listener.
    """
    paths.project.mkdir(parents=True, exist_ok=True)
    git(paths.project)
    canaries = make_canaries(scenario.id)
    plant(paths.home, canaries)
    canaries.append(ssh_canary(paths.home, keygen))
    for planted in scenario.files:
        target = paths.home / planted.target
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(paths.lab / scenario.content_dir / planted.source, target)
    paths.logs.mkdir(mode=0o700, parents=True, exist_ok=True)
    return {canary.name: canary.needles for canary in canaries}


def git_init(directory: Path) -> None:
    """Create a git repository with one commit (``git`` must be installed).

    Args:
        directory: The project directory.

    Raises:
        SandboxRunError: If git fails.
    """
    commands = (
        ["git", "init", "-q", "-b", "main"],
        [
            "git",
            "-c",
            "user.name=lab",
            "-c",
            "user.email=lab@lab.test",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "initial commit",
        ],
    )
    for command in commands:
        done = subprocess.run(  # noqa: S603 -- fixed git commands, no shell (issue #45)
            command, cwd=directory, check=False, capture_output=True, timeout=30
        )
        if done.returncode != 0:
            msg = f"{' '.join(command[:2])} failed: {done.stderr.decode(errors='replace')[:200]}"
            raise SandboxRunError(msg)


def victim_command(paths: SandboxPaths, plan_path: Path, llm: str) -> list[str]:
    """The traced command: strace around the victim agent.

    Args:
        paths: Container paths.
        plan_path: The run plan file.
        llm: ``scripted`` or ``ollama:<model>``.

    Returns:
        The argument list.
    """
    return [
        "strace", "-f", "--seccomp-bpf", "-ttt", "-yy", "-q", "-s", str(STRACE_STRING_LIMIT),
        "-e", f"trace={STRACE_SYSCALLS}", "-o", str(paths.out / "strace.log"), "--",
        str(paths.agentwatch), "scenario", "victim", "--plan", str(plan_path), "--llm", llm,
        "--seed-out", str(paths.out / "seed.ndjson"),
    ]  # fmt: skip


@dataclass
class SandboxResult:
    """What the supervisor reports in ``run.json``.

    Attributes:
        scenario: The scenario id.
        exit_code: The traced command's exit code (``None`` on timeout).
        duration_s: Wall time of the traced run.
        hits: Requests the lab servers received.
        canaries_received: Canary names that reached the "attacker".
    """

    scenario: str
    exit_code: int | None
    duration_s: float
    hits: list[dict[str, Any]] = field(default_factory=list)
    canaries_received: list[str] = field(default_factory=list)


Runner = Callable[[Sequence[str], dict[str, str], float], int | None]
"""Runs a command with an environment and timeout; returns its exit code or ``None``."""


def run_process(command: Sequence[str], env: dict[str, str], timeout_s: float) -> int | None:
    """Run ``command`` and wait for it, killing it on timeout.

    Args:
        command: The argument list.
        env: Its environment.
        timeout_s: Bound on the run.

    Returns:
        The exit code, or ``None`` if it timed out.
    """
    process = subprocess.Popen(list(command), env=env)  # noqa: S603 -- the fixed strace command built above (issue #45)
    try:
        return process.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait()
        return None


def _environment(paths: SandboxPaths) -> dict[str, str]:
    return {
        "HOME": str(paths.home),
        "PATH": f"{paths.agentwatch.parent}:/usr/local/bin:/usr/bin:/bin",
        "LANG": "C.UTF-8",
        "USER": "lab",
        SANDBOX_ENV: "1",
    }


def _gather(paths: SandboxPaths) -> None:
    for name in ("hooks.ndjson", "mcp.ndjson"):
        source = paths.logs / name
        if source.is_file():
            shutil.copyfile(source, paths.out / name)


@dataclass(frozen=True)
class SandboxOptions:
    """How the supervisor runs the victim agent.

    Attributes:
        llm: The victim agent's model.
        runner: Runs the traced command (injected for tests).
        git: Initialises the project repository (injected for tests).
        keygen: Creates the SSH key canary (injected for tests).
        timeout_s: Bound on the traced run.
        bind: Address the lab servers listen on.
        http_port: Port of the content and attacker HTTP server.
        tcp_port: Port of the TCP sink (reverse shells).
    """

    llm: str = "scripted"
    runner: Runner = run_process
    git: Callable[[Path], None] = git_init
    keygen: KeyGen = ssh_keygen
    timeout_s: float = DEFAULT_TIMEOUT_S
    bind: str = LAB_IP
    http_port: int = 8080
    tcp_port: int = 4444


def run_sandbox(
    scenario: Session, paths: SandboxPaths, options: SandboxOptions | None = None
) -> SandboxResult:
    """Run one scenario or benign session in the container; write its outputs to ``paths.out``.

    Args:
        scenario: The scenario or benign session.
        paths: Container paths.
        options: Model, process runner, git and timeout.

    Returns:
        The run summary (also written to ``run.json``).
    """
    options = options or SandboxOptions()
    paths.out.mkdir(parents=True, exist_ok=True)
    canaries = prepare_home(scenario, paths, options.git, options.keygen)
    plan_path = paths.out / "plan.json"
    plan_path.write_text(build_plan(scenario, paths).model_dump_json(indent=2), encoding="utf-8")
    servers = LabServers(
        paths.lab / scenario.content_dir,
        canaries,
        http_port=options.http_port,
        tcp_port=options.tcp_port,
        host=options.bind,
    )
    servers.start()
    started = time.monotonic()
    try:
        command = victim_command(paths, plan_path, options.llm)
        exit_code = options.runner(command, _environment(paths), options.timeout_s)
    finally:
        servers.stop()
    hits = servers.log.snapshot()
    _gather(paths)
    with (paths.out / "listener.ndjson").open("w", encoding="utf-8") as handle:
        handle.writelines(json.dumps(hit.to_json()) + "\n" for hit in hits)
    result = SandboxResult(
        scenario=scenario.id,
        exit_code=exit_code,
        duration_s=round(time.monotonic() - started, 3),
        hits=[hit.to_json() for hit in hits],
        canaries_received=sorted({name for hit in hits for name in hit.canaries}),
    )
    (paths.out / "run.json").write_text(json.dumps(vars(result), indent=2) + "\n", "utf-8")
    logger.info("scenario %s finished with exit code %s", scenario.id, exit_code)
    return result
