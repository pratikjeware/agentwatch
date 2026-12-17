"""Agent lineage: attribute each process to the AI agent that caused it.

This is the core idea of AgentWatch (README section 4). The engine keeps an
in-memory process table built from fork, exec and exit observations, and for
any process walks parent links up to the nearest **agent root** (a process
matching an :class:`~agentwatch.signatures.AgentSignature`). The result is an
:class:`Attribution` with the agent's name, a session id, the depth below the
root and, if the process belongs to an MCP server started by the agent, that
server's name.

Design points:

* **PID reuse.** Processes are keyed by ``(pid, start_time)``. A new start
  time for a known pid replaces the old record, and a parent link is only
  accepted if the parent started no later than the child (within
  :data:`START_TIME_TOLERANCE`), so a recycled pid never inherits an agent.
* **Parents outlive their exit.** A child keeps the parent link recorded when
  it was created, even after the parent exits and the OS reparents the child
  to ``launchd``/``init``. Exited records are kept while they still have
  children in the table and removed when the last one goes.
* **Bounded memory.** The table holds at most ``max_processes`` records; on
  overflow the oldest exited records go first, then the oldest records.
* **Late start.** Processes that already existed when collection began are
  learned lazily from the first event that mentions them, or up front from a
  process snapshot (:mod:`agentwatch.snapshot`).
"""

import logging
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath

from agentwatch.signatures import Signatures, command_layers, mcp_server_name
from agentwatch.telemetry import Lifecycle, Observation, ProcessImage

logger = logging.getLogger(__name__)

START_TIME_TOLERANCE = timedelta(milliseconds=100)
"""Slack when comparing start times from different sources.

eslogger reports microseconds, Tetragon nanoseconds, and a psutil snapshot on
Linux derives start times from clock ticks (10 ms). 100 ms absorbs that while
a pid is not reused that quickly in practice.
"""

MAX_WALK = 64
"""Most parent links followed for one attribution (bounds cycles and deep trees)."""

DEFAULT_MAX_PROCESSES = 65_536
"""Default bound on the process table size."""


@dataclass(frozen=True, slots=True)
class ConfiguredServer:
    """An MCP server declared in an agent's MCP config file.

    Attributes:
        name: The server's key in the config (``mcpServers.<name>``).
        command: Base name of the configured command, e.g. ``npx``.
        args: The configured arguments.
    """

    name: str
    command: str
    args: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Attribution:
    """The agent a process belongs to.

    Attributes:
        name: Agent signature name, e.g. ``claude_code``.
        session_id: Identifier of the agent root process instance, formed as
            ``<name>-<root pid>-<root start, UTC, YYYYMMDDTHHMMSSZ>``.
        depth: Parent hops from the agent root (0 for the root itself).
        root_pid: Pid of the agent root.
        mcp_server: Name of the MCP server the process belongs to, if any.
    """

    name: str
    session_id: str
    depth: int
    root_pid: int
    mcp_server: str | None = None


@dataclass(slots=True)
class ProcessRecord:
    """One process in the table.

    Attributes:
        image: Latest known image (updated on exec).
        parent: ``(pid, start_time)`` of the parent, if known.
        exited: Whether an exit was observed.
        children: Number of records whose ``parent`` is this record.
    """

    image: ProcessImage
    parent: tuple[int, datetime] | None = None
    exited: bool = False
    children: int = 0

    @property
    def key(self) -> tuple[int, datetime]:
        """``(pid, start_time)`` of this record."""
        return (self.image.pid, self.image.start_time)


def _same_start(a: datetime, b: datetime) -> bool:
    return abs(a - b) <= START_TIME_TOLERANCE


def _session_id(name: str, root: ProcessImage) -> str:
    stamp = root.start_time.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")
    return f"{name}-{root.pid}-{stamp}"


@dataclass
class ProcessTable:
    """Process records keyed by pid, with parent links and bounded size."""

    max_processes: int = DEFAULT_MAX_PROCESSES
    _records: dict[int, ProcessRecord] = field(default_factory=dict)
    evictions: int = 0

    def __len__(self) -> int:
        """Number of records held."""
        return len(self._records)

    def get(self, pid: int, start_time: datetime | None = None) -> ProcessRecord | None:
        """Return the record for ``pid``, optionally checking its start time.

        Args:
            pid: Process id.
            start_time: If given, the record must have this start time.

        Returns:
            The record, or ``None``.
        """
        record = self._records.get(pid)
        if record is None or start_time is None:
            return record
        return record if _same_start(record.image.start_time, start_time) else None

    def parent_of(self, record: ProcessRecord) -> ProcessRecord | None:
        """Return the live record of ``record``'s parent, if still in the table."""
        if record.parent is None:
            return None
        return self.get(*record.parent)

    def upsert(self, image: ProcessImage, parent: ProcessImage | None = None) -> ProcessRecord:
        """Add or refresh a process.

        A record with the same pid and start time is updated in place (its
        arguments are kept if the new image has none, and its start time is
        kept, so that identifiers derived from it stay stable). A different start time
        means the pid was reused: a newer process replaces the record, an
        older (stale) image is ignored.

        Args:
            image: The process image.
            parent: The parent's image, used to link the record when it has
                no parent yet. Defaults to the table's record for
                ``image.ppid``.

        Returns:
            The record now in the table for ``image.pid``.
        """
        record = self._records.get(image.pid)
        if record is not None and _same_start(record.image.start_time, image.start_time):
            if image.args is None and record.image.args is not None:
                image = replace(image, args=record.image.args)
            # Keep the first-known start time: sources measure it differently
            # (a /proc snapshot in 10 ms ticks, strace at the fork call), and
            # agent.session_id must not change between two events of one root.
            record.image = replace(image, start_time=record.image.start_time)
        elif record is not None and image.start_time < record.image.start_time:
            return record
        else:
            if record is not None:
                self._remove(record)
            record = ProcessRecord(image)
            self._records[image.pid] = record
            self._bound()
        if record.parent is None:
            self._link(record, parent)
        return record

    def _link(self, record: ProcessRecord, parent_image: ProcessImage | None) -> None:
        parent: ProcessRecord | None
        if parent_image is not None:
            parent = self.upsert(parent_image)
        elif record.image.ppid is not None:
            parent = self._records.get(record.image.ppid)
        else:
            parent = None
        if parent is None or parent is record:
            return
        if parent.image.start_time > record.image.start_time + START_TIME_TOLERANCE:
            return  # a recycled pid: this "parent" started after the child
        record.parent = parent.key
        parent.children += 1

    def fork(self, child: ProcessImage, parent: ProcessImage) -> ProcessRecord:
        """Record a fork: ``child`` is a copy of ``parent`` with a new pid.

        Args:
            child: The child image (arguments default to the parent's).
            parent: The forking process.

        Returns:
            The child's record.
        """
        parent_record = self.upsert(parent)
        if child.args is None:
            child = replace(child, args=parent_record.image.args)
        existing = self.get(child.pid, child.start_time)
        if existing is not None and existing.parent is not None:
            self._unlink(existing)
        return self.upsert(child, parent)

    def exit(self, image: ProcessImage) -> None:
        """Mark a process exited and drop it once it has no children.

        Args:
            image: The exiting process.
        """
        record = self.get(image.pid, image.start_time)
        if record is None:
            return
        record.exited = True
        self._collect(record)

    def _collect(self, record: ProcessRecord) -> None:
        while record.exited and record.children == 0:
            parent = self.parent_of(record)
            self._remove(record)
            if parent is None:
                return
            record = parent

    def _unlink(self, record: ProcessRecord) -> None:
        parent = self.parent_of(record)
        record.parent = None
        if parent is not None:
            parent.children -= 1
            self._collect(parent)

    def _remove(self, record: ProcessRecord) -> None:
        del self._records[record.image.pid]
        parent = self.parent_of(record)
        if parent is not None:
            parent.children -= 1

    def _bound(self) -> None:
        if len(self._records) <= self.max_processes:
            return
        # Evict down to 15/16 of the bound so a full table is not rescanned on every insert.
        overflow = len(self._records) - (self.max_processes - self.max_processes // 16)
        victims = [r for r in self._records.values() if r.exited][:overflow]
        if len(victims) < overflow:
            live = [r for r in self._records.values() if not r.exited]
            victims += live[: overflow - len(victims)]
        for victim in victims:
            self._remove(victim)
        self.evictions += len(victims)
        logger.warning(
            "process table full; evicted oldest records",
            extra={"evicted": len(victims), "max_processes": self.max_processes},
        )

    def ancestry(self, record: ProcessRecord) -> list[ProcessRecord]:
        """Return ``record`` followed by its ancestors, nearest first.

        Args:
            record: Starting record.

        Returns:
            At most :data:`MAX_WALK` records; stops at a missing parent or a
            cycle.
        """
        chain = [record]
        seen = {record.image.pid}
        current = self.parent_of(record)
        while current is not None and len(chain) < MAX_WALK and current.image.pid not in seen:
            chain.append(current)
            seen.add(current.image.pid)
            current = self.parent_of(current)
        return chain


class LineageEngine:
    """Maintain the process table from observations and attribute processes."""

    def __init__(
        self,
        signatures: Signatures,
        configured_servers: Iterable[ConfiguredServer] = (),
        max_processes: int = DEFAULT_MAX_PROCESSES,
    ) -> None:
        """Create an engine.

        Args:
            signatures: Agent and MCP signatures.
            configured_servers: MCP servers from agent config files; matched
                before the generic MCP signatures.
            max_processes: Bound on the process table.
        """
        self.signatures = signatures
        self.configured_servers = tuple(configured_servers)
        self.table = ProcessTable(max_processes=max_processes)
        self._agent_cache: dict[ProcessImage, str | None] = {}
        self._mcp_cache: dict[ProcessImage, str | None] = {}
        self._cache_limit = max_processes

    def seed(self, images: Iterable[ProcessImage]) -> int:
        """Load pre-existing processes, parents before children.

        Args:
            images: Process images, for example from a snapshot.

        Returns:
            Number of records added or refreshed.
        """
        ordered = sorted(images, key=lambda image: image.start_time)
        for image in ordered:
            self.table.upsert(image)
        return len(ordered)

    def observe(self, observation: Observation) -> ProcessRecord:
        """Apply an observation to the process table.

        Args:
            observation: A parsed event.

        Returns:
            The record of the acting process (for fork, the child).
        """
        process, parent = observation.process, observation.parent
        if observation.lifecycle is Lifecycle.FORK and parent is not None:
            return self.table.fork(process, parent)
        record = self.table.upsert(process, parent)
        if observation.lifecycle is Lifecycle.EXIT:
            self.table.exit(process)
        return record

    def attribute(self, record: ProcessRecord) -> Attribution | None:
        """Find the agent that ``record`` belongs to.

        The nearest ancestor (or the process itself) matching an agent
        signature is the root. Among the processes strictly between the root
        and ``record`` (inclusive of ``record``), the one nearest the root
        that is an MCP server names ``mcp_server``.

        Args:
            record: The process to attribute.

        Returns:
            The attribution, or ``None`` if no ancestor is an agent root.
        """
        chain = self.table.ancestry(record)
        for depth, candidate in enumerate(chain):
            agent = self.agent_name(candidate.image)
            if agent is None:
                continue
            below_root = reversed(chain[:depth])
            server = next(filter(None, (self.mcp_server(r.image) for r in below_root)), None)
            return Attribution(
                name=agent,
                session_id=_session_id(agent, candidate.image),
                depth=depth,
                root_pid=candidate.image.pid,
                mcp_server=server,
            )
        return None

    def _cached(
        self,
        cache: dict[ProcessImage, str | None],
        image: ProcessImage,
        compute: Callable[[ProcessImage], str | None],
    ) -> str | None:
        """Memoise a signature lookup; images are immutable, so results never go stale."""
        if image in cache:
            return cache[image]
        if len(cache) >= self._cache_limit:
            cache.clear()  # bounded memory; entries are cheap to recompute
        result = cache[image] = compute(image)
        return result

    def agent_name(self, image: ProcessImage) -> str | None:
        """Return the name of the agent signature ``image`` matches, if any."""
        return self._cached(self._agent_cache, image, self._match_agent)

    def mcp_server(self, image: ProcessImage) -> str | None:
        """Return the MCP server name ``image`` is recognised as, if any."""
        return self._cached(self._mcp_cache, image, self._match_mcp)

    def _match_agent(self, image: ProcessImage) -> str | None:
        layers = command_layers(image, self.signatures)
        for signature in self.signatures.agents:
            if any(m.match(image, layers) is not None for m in signature.match):
                return signature.name
        return None

    def _match_mcp(self, image: ProcessImage) -> str | None:
        layers = command_layers(image, self.signatures)
        for server in self.configured_servers:
            if any(lay.name == server.command and lay.args == server.args for lay in layers):
                return server.name
        for signature in self.signatures.mcp_servers:
            layer = signature.match.match(image, layers)
            if layer is not None:
                name = mcp_server_name(layer, signature)
                if name is not None:
                    return name
        return None

    def is_quiet(self, image: ProcessImage) -> bool:
        """Whether ``image`` matches a ``quiet_processes`` matcher."""
        layers = command_layers(image, self.signatures)
        return any(m.match(image, layers) is not None for m in self.signatures.quiet_processes)


def command_basename(command: str) -> str:
    """Base name of a configured command (``/usr/local/bin/npx`` → ``npx``).

    Args:
        command: Command as written in an MCP config file.

    Returns:
        Its final path component.
    """
    return PurePosixPath(command).name or command
