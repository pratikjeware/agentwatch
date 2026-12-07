"""Turn observations into common-schema events (README section 7).

The normaliser is a pure function: it takes an
:class:`~agentwatch.telemetry.Observation`, the lineage
:class:`~agentwatch.lineage.Attribution` (if any), the parent's image from the
process table and host facts, and builds an
:class:`~agentwatch.schema.AgentWatchEvent`. Constructing the pydantic model
validates every field, so an event that leaves the normaliser conforms to
``schema/agentwatch_event.schema.json``.
"""

import shlex
from collections.abc import Callable
from dataclasses import dataclass

from agentwatch.lineage import Attribution
from agentwatch.schema import (
    Agent,
    AgentWatchEvent,
    CodeSignature,
    Destination,
    EventInfo,
    File,
    Host,
    ParentProcess,
    Process,
    User,
)
from agentwatch.telemetry import Observation, ProcessImage

UserResolver = Callable[[int], str | None]
"""Maps a numeric uid to a user name (``None`` if unknown)."""


@dataclass(frozen=True, slots=True)
class HostContext:
    """Facts about the endpoint that sources do not always report.

    Attributes:
        name: Host name used when the source gives none.
        resolve_user: Looks up user names for uids.
    """

    name: str
    resolve_user: UserResolver


def command_line(args: tuple[str, ...] | None) -> str | None:
    """Join an argument vector into a shell-quoted command line.

    Args:
        args: The argument vector, or ``None``.

    Returns:
        For example ``curl -d @creds 'https://x.example/a b'``, or ``None``.
    """
    if not args:
        return None
    return shlex.join(args)


def _process(image: ProcessImage, parent: ProcessImage | None) -> Process:
    signature = None
    if image.signing_id is not None or image.team_id is not None:
        signature = CodeSignature(signing_id=image.signing_id, team_id=image.team_id)
    parent_model = None
    if parent is not None:
        parent_model = ParentProcess(pid=parent.pid, name=parent.name, executable=parent.executable)
    elif image.ppid is not None:
        parent_model = ParentProcess(pid=image.ppid)
    return Process(
        pid=image.pid,
        ppid=image.ppid if image.ppid is not None else (parent.pid if parent else None),
        name=image.name,
        executable=image.executable,
        args=list(image.args) if image.args is not None else None,
        command_line=command_line(image.args),
        start=image.start_time,
        parent=parent_model,
        code_signature=signature,
    )


def _agent(attribution: Attribution | None) -> Agent | None:
    if attribution is None:
        return None
    return Agent(
        name=attribution.name,
        session_id=attribution.session_id,
        depth=attribution.depth,
        root_pid=attribution.root_pid,
        mcp_server=attribution.mcp_server,
    )


def normalize(
    observation: Observation,
    attribution: Attribution | None,
    parent: ProcessImage | None,
    host: HostContext,
) -> AgentWatchEvent:
    """Build the common-schema event for one observation.

    Args:
        observation: The parsed sensor record.
        attribution: Lineage result for the acting process, if any.
        parent: The acting process's parent from the process table, if known.
        host: Host name and user lookup.

    Returns:
        A validated event.

    Raises:
        pydantic.ValidationError: If a field violates the schema (a bug in a
            source parser, since parsers check their inputs).
    """
    image = observation.process
    user = None
    if image.uid is not None:
        user = User(id=image.uid, name=host.resolve_user(image.uid))
    file = None
    if observation.file is not None:
        file = File(
            path=observation.file.path,
            operation=observation.file.operation,
            target_path=observation.file.target_path,
        )
    destination = None
    if observation.network is not None:
        destination = Destination(ip=observation.network.ip, port=observation.network.port)
    return AgentWatchEvent(
        timestamp=observation.timestamp,
        event=EventInfo(
            category=observation.category, action=observation.action, source=observation.source
        ),
        host=Host(name=observation.host_name or host.name, os=observation.host_os),
        user=user,
        process=_process(image, parent or observation.parent),
        file=file,
        destination=destination,
        agent=_agent(attribution),
    )
