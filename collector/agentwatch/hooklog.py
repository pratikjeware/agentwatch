"""The Claude Code hook logger: one hook payload in, one event appended.

``agentwatch hook claude-code`` is registered as a command hook (see
``hooks/settings.example.json``). For each hook event Claude Code starts it
with the payload on stdin; it

1. reads the payload, refusing more than :data:`MAX_PAYLOAD_BYTES`;
2. reads its own ancestor chain and attributes itself to the agent root
   (:mod:`agentwatch.selflineage`), so the event carries the same
   ``agent.session_id`` as sensor events from the same Claude Code process;
3. builds the event (:func:`agentwatch.sources.claude_hooks.parse_hook`),
   redacting secrets;
4. appends it to the hook log (:class:`agentwatch.eventlog.EventLog`).

It is a detector, never a gate (README M2): it writes nothing to stdout
(Claude Code would add stdout of ``UserPromptSubmit`` and ``SessionStart``
hooks to the model's context) and the CLI turns every expected failure into
a logged error with exit code 0. ADR 0011 explains why the example settings
also run it with ``"async": true``.
"""

import json
import os
import pwd
import shlex
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO

from agentwatch.eventlog import EventLog
from agentwatch.schema import AgentWatchEvent, Host, HostOS, User
from agentwatch.selflineage import attribute_chain
from agentwatch.signatures import Signatures
from agentwatch.sources.claude_hooks import HookContext, parse_hook
from agentwatch.sources.fields import Record
from agentwatch.telemetry import ProcessImage

HOOK_EVENTS: tuple[tuple[str, bool], ...] = (
    ("SessionStart", True),
    ("UserPromptSubmit", False),
    ("PreToolUse", True),
    ("PostToolUse", True),
    ("PostToolUseFailure", True),
    ("SessionEnd", True),
)
"""Events registered by :func:`hook_settings`, and whether each takes a
matcher (``UserPromptSubmit`` does not)."""

SETTINGS_PLACEHOLDER = "/path/to/agentwatch/.venv/bin/agentwatch"
"""Executable path used in ``hooks/settings.example.json``."""

MAX_PAYLOAD_BYTES = 64 * 1024 * 1024
"""Largest accepted hook payload. A ``Write`` of a large file carries the
whole content in ``tool_input``; 64 MiB is far above what Claude Code sends."""

ChainProvider = Callable[[], Sequence[ProcessImage]]
"""Returns the running process and its ancestors, nearest first."""


class HookError(Exception):
    """Raised when the hook payload cannot be read or decoded."""


def host_os(platform: str = sys.platform) -> HostOS:
    """Map ``sys.platform`` to ``host.os``.

    Args:
        platform: A ``sys.platform`` value.

    Returns:
        ``macos`` or ``linux``.

    Raises:
        HookError: On any other platform.
    """
    if platform == "darwin":
        return HostOS.MACOS
    if platform.startswith("linux"):
        return HostOS.LINUX
    msg = f"unsupported platform {platform!r}: AgentWatch runs on macOS and Linux"
    raise HookError(msg)


def read_payload(stream: BinaryIO, max_bytes: int = MAX_PAYLOAD_BYTES) -> Record:
    """Read and decode one JSON object from ``stream``.

    Args:
        stream: Binary input (stdin).
        max_bytes: Largest accepted payload.

    Returns:
        The decoded object.

    Raises:
        HookError: If the input is too large, not UTF-8 JSON, or not an object.
    """
    data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        msg = f"hook payload exceeds {max_bytes} bytes"
        raise HookError(msg)
    try:
        payload = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        msg = f"hook payload is not valid UTF-8 JSON: {exc}"
        raise HookError(msg) from exc
    if not isinstance(payload, dict):
        msg = f"hook payload is a JSON {type(payload).__name__}, expected an object"
        raise HookError(msg)
    return payload


def build_context(
    chain: Sequence[ProcessImage],
    signatures: Signatures,
    host: Host,
    user: User | None,
    now: datetime,
) -> HookContext:
    """Attribute the hook process and collect the facts the payload lacks.

    Args:
        chain: The hook process and its ancestors, nearest first.
        signatures: Agent signatures.
        host: The ``host`` object.
        user: The ``user`` object.
        now: The time to stamp on the event.

    Returns:
        The context for :func:`~agentwatch.sources.claude_hooks.parse_hook`.
    """
    lineage = attribute_chain(chain, signatures)
    actor = lineage.root
    if actor is None and len(chain) > 1:
        actor = chain[1]
    return HookContext(timestamp=now, host=host, user=user, lineage=lineage, actor=actor)


@dataclass(frozen=True, slots=True)
class HookEnvironment:
    """What the hook logger needs from its surroundings (injected for tests).

    Attributes:
        signatures: Agent signatures for lineage.
        host: The ``host`` object.
        user: The ``user`` object.
        chain: Reads the running process's ancestor chain.
        clock: Returns the current time.
    """

    signatures: Signatures
    host: Host
    user: User | None
    chain: ChainProvider
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))


def log_hook(stream: BinaryIO, out: Path, environment: HookEnvironment) -> AgentWatchEvent:
    """Read one payload, build its event and append it to ``out``.

    Args:
        stream: Where the payload comes from (stdin).
        out: The hook log.
        environment: Signatures, host, user, process chain and clock.

    Returns:
        The event written.

    Raises:
        HookError: If the payload cannot be read.
        agentwatch.sources.fields.SourceFormatError: If a required payload
            field is missing.
        agentwatch.eventlog.EventLogError: If the log cannot be written.
    """
    now = environment.clock()
    payload = read_payload(stream)
    context = build_context(
        environment.chain(), environment.signatures, environment.host, environment.user, now
    )
    event = parse_hook(payload, context)
    with EventLog(out) as log:
        log.write(event)
    return event


def current_user() -> User:
    """Return the ``user`` object for the effective user of this process.

    Returns:
        The user id and, if it has a passwd entry, its name.
    """
    uid = os.geteuid()
    try:
        name: str | None = pwd.getpwuid(uid).pw_name
    except KeyError:
        name = None  # uid without a passwd entry (e.g. a container user): leave name unset
    return User(id=uid, name=name)


def hook_settings(executable: str) -> dict[str, Any]:
    """Build the Claude Code ``settings.json`` fragment that registers the hook logger.

    Every event in :data:`HOOK_EVENTS` runs ``<executable> hook claude-code``
    for all tools (matcher ``*``) with ``"async": true``, so the hook never
    delays or blocks the agent (ADR 0011).

    Args:
        executable: Absolute path of the ``agentwatch`` command; it is shell
            quoted because Claude Code runs hook commands through a shell.

    Returns:
        A ``{"hooks": {...}}`` mapping to merge into a settings file.
    """
    handler = {
        "type": "command",
        "command": f"{shlex.quote(executable)} hook claude-code",
        "async": True,
    }
    hooks: dict[str, Any] = {}
    for event, takes_matcher in HOOK_EVENTS:
        group: dict[str, Any] = {"matcher": "*"} if takes_matcher else {}
        hooks[event] = [{**group, "hooks": [dict(handler)]}]
    return {"hooks": hooks}
