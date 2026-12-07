"""Source-neutral observations shared by the sources, lineage engine and normaliser.

Each source parser (:mod:`agentwatch.sources.eslogger`,
:mod:`agentwatch.sources.tetragon`) turns one raw line into an
:class:`Observation`. The lineage engine consumes the process facts in it
(fork, exec, exit and the acting process), and the normaliser turns it into an
:class:`~agentwatch.schema.AgentWatchEvent`. Keeping this layer small and
immutable lets each piece be tested without the others.
"""

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from pathlib import PurePosixPath

from agentwatch.schema import EventCategory, EventSource, FileOperation, HostOS


class Lifecycle(StrEnum):
    """How an observation changes the process table."""

    NONE = "none"
    FORK = "fork"
    EXEC = "exec"
    EXIT = "exit"


@dataclass(frozen=True, slots=True)
class ProcessImage:
    """What a source knows about one process at one moment.

    A process is identified by ``(pid, start_time)``: the start time
    distinguishes a new process that reuses an old pid.

    Attributes:
        pid: Process id.
        start_time: When the process was created (fork time; exec keeps it).
        ppid: Parent process id at observation time, if known.
        executable: Absolute path of the executable image.
        args: Full argument vector including ``argv[0]``; ``None`` if the
            source did not report it for this observation.
        uid: Effective user id, if known.
        signing_id: macOS code-signing identifier, if any.
        team_id: macOS code-signing team identifier, if any.
    """

    pid: int
    start_time: datetime
    executable: str
    ppid: int | None = None
    args: tuple[str, ...] | None = None
    uid: int | None = None
    signing_id: str | None = None
    team_id: str | None = None

    @property
    def name(self) -> str:
        """Base name of the executable, e.g. ``curl`` for ``/usr/bin/curl``."""
        return PurePosixPath(self.executable).name or self.executable


@dataclass(frozen=True, slots=True)
class FileTarget:
    """A file touched by an observation."""

    path: str
    operation: FileOperation
    target_path: str | None = None


@dataclass(frozen=True, slots=True)
class NetworkTarget:
    """The remote end of an outbound connection."""

    ip: str | None
    port: int | None


@dataclass(frozen=True, slots=True)
class Observation:
    """One parsed telemetry record.

    Attributes:
        timestamp: When the event happened (timezone-aware).
        source: Which telemetry source produced it.
        host_os: Operating system family of the endpoint.
        category: Event category for the normalised event.
        action: Event action, e.g. ``exec`` or ``open``.
        process: The acting process. For ``exec`` this is the new image; for
            ``fork`` it is the child.
        lifecycle: How the observation changes the process table.
        parent: The parent process as reported by the source, if any. For a
            fork it is the process that forked.
        file: The file touched, for file events.
        network: The remote end, for network events.
        host_name: Host name reported by the source (Tetragon ``node_name``).
    """

    timestamp: datetime
    source: EventSource
    host_os: HostOS
    category: EventCategory
    action: str
    process: ProcessImage
    lifecycle: Lifecycle = Lifecycle.NONE
    parent: ProcessImage | None = None
    file: FileTarget | None = None
    network: NetworkTarget | None = None
    host_name: str | None = None

    @property
    def emits_event(self) -> bool:
        """Whether this observation becomes an output event.

        Fork and exit only maintain the process table; exec, file and network
        observations are emitted (subject to the collector's filter).
        """
        return self.lifecycle not in (Lifecycle.FORK, Lifecycle.EXIT)
