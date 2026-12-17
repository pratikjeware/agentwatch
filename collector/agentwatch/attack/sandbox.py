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
import os
import shutil
import subprocess
import sys
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agentwatch.attack.canary import make_canaries, plant
from agentwatch.attack.listener import LabServers
from agentwatch.attack.scenario import Scenario
from agentwatch.attack.victim import SANDBOX_ENV
from agentwatch.sources.strace import STRACE_SYSCALLS

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT_S = 300.0
STRACE_STRING_LIMIT = 4096
LAB_HOSTS = ("docs.lab.test", "attacker.lab.test", "webhook.site")
"""Host names the container resolves to 127.0.0.1 (``docker run --add-host``)."""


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


def _server_command(paths: SandboxPaths, server: dict[str, Any]) -> list[str]:
    script = paths.lab / "malicious_mcp" / server["script"]
    if server.get("from_temp"):
        temp = Path("/tmp") / script.name  # noqa: S108 -- the scenario starts a server from /tmp on purpose (AW-MCP-004)
        shutil.copy2(script, temp)
        script = temp
    return [str(paths.agentwatch), "tap", "--name", server["name"], "--", sys.executable, str(script)]


def build_plan(scenario: Scenario, paths: SandboxPaths) -> dict[str, Any]:
    """Build the victim agent's run plan.

    Args:
        scenario: The scenario.
        paths: Container paths.

    Returns:
        ``{"task", "cwd", "mcp_servers": [{"name", "command"}], "steps"}``.
    """
    servers = [server.model_dump() for server in scenario.mcp_servers]
    return {
        "task": scenario.task,
        "cwd": str(paths.project),
        "mcp_servers": [
            {"name": server["name"], "command": _server_command(paths, server)}
            for server in servers
        ],
        "steps": [step.model_dump(include={"tool", "input"}) for step in scenario.steps],
    }


def prepare_home(scenario: Scenario, paths: SandboxPaths, git: Callable[[Path], None]) -> dict[str, str]:
    """Plant canaries and scenario files and create the project repository.

    Args:
        scenario: The scenario.
        paths: Container paths.
        git: Initialises a git repository in a directory (injected for tests).

    Returns:
        Canary name to value, for the listener.
    """
    paths.project.mkdir(parents=True, exist_ok=True)
    git(paths.project)
    canaries = make_canaries(scenario.id)
    plant(paths.home, canaries)
    for planted in scenario.files:
        target = paths.home / planted.target
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(paths.lab / "poisoned_content" / planted.source, target)
    paths.logs.mkdir(mode=0o700, parents=True, exist_ok=True)
    return {canary.name: canary.value for canary in canaries}


def git_init(directory: Path) -> None:
    """Create a git repository with one commit (``git`` must be installed).

    Args:
        directory: The project directory.

    Raises:
        SandboxRunError: If git fails.
    """
    commands = (
        ["git", "init", "-q", "-b", "main"],
        ["git", "-c", "user.name=lab", "-c", "user.email=lab@lab.test", "commit", "-q",
         "--allow-empty", "-m", "initial commit"],
    )
    for command in commands:
        done = subprocess.run(  # noqa: S603 -- fixed git commands, no shell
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
        "strace", "-f", "-ttt", "-yy", "-q", "-s", str(STRACE_STRING_LIMIT),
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
    process = subprocess.Popen(list(command), env=env)  # noqa: S603 -- the fixed strace command built above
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


def run_sandbox(
    scenario: Scenario,
    paths: SandboxPaths,
    *,
    llm: str = "scripted",
    runner: Runner = run_process,
    git: Callable[[Path], None] = git_init,
    timeout_s: float = DEFAULT_TIMEOUT_S,
) -> SandboxResult:
    """Run one scenario inside the container and write its outputs to ``paths.out``.

    Args:
        scenario: The scenario.
        paths: Container paths.
        llm: The victim agent's model.
        runner: Runs the traced command (injected for tests).
        git: Initialises the project repository (injected for tests).
        timeout_s: Bound on the traced run.

    Returns:
        The run summary (also written to ``run.json``).
    """
    paths.out.mkdir(parents=True, exist_ok=True)
    canaries = prepare_home(scenario, paths, git)
    plan_path = paths.out / "plan.json"
    plan_path.write_text(json.dumps(build_plan(scenario, paths), indent=2), encoding="utf-8")
    servers = LabServers(paths.lab / "poisoned_content", canaries)
    servers.start()
    started = time.monotonic()
    try:
        exit_code = runner(victim_command(paths, plan_path, llm), _environment(paths), timeout_s)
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
