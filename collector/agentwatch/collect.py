"""The collection pipeline: sensor lines in, agent-tagged NDJSON out.

For every input line the collector

1. bounds it and hands it to the source's line parser, which decodes it
   (oversized and malformed lines are counted, logged and skipped, or abort
   the run with ``strict``);
2. receives zero or more :class:`~agentwatch.telemetry.Observation` objects:
   JSON sources (``eslogger``, Tetragon) give at most one per line, the
   stateful strace source can complete several with one line, and gives the
   rest when the input ends;
3. updates the lineage engine's process table;
4. **filters early** (README M1): an event is kept if its process descends
   from an agent root, or if it touches a sensitive path, unless the acting
   process is "quiet" (an Electron helper) and the path is not sensitive.
   ``keep_all`` disables the filter for debugging;
5. normalises the observation and writes one JSON line.
"""

import json
import logging
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol, TextIO

from agentwatch.lineage import LineageEngine, ProcessRecord
from agentwatch.normalize import HostContext, normalize
from agentwatch.schema import AgentWatchEvent
from agentwatch.sources import eslogger, tetragon
from agentwatch.sources.fields import Record, SourceFormatError
from agentwatch.sources.strace import StraceParser
from agentwatch.telemetry import Observation

logger = logging.getLogger(__name__)

DEFAULT_MAX_LINE_CHARS = 1024 * 1024
"""Longest accepted input line. eslogger exec events with a large environment
are tens of kilobytes; a megabyte leaves ample room."""


class CollectError(Exception):
    """Raised when collection must stop, e.g. a malformed line in strict mode."""


class Source(StrEnum):
    """Telemetry sources the collector can read."""

    ESLOGGER = "eslogger"
    TETRAGON = "tetragon"
    STRACE = "strace"


RecordParser = Callable[[Record], Observation | None]


class LineParser(Protocol):
    """Turns input lines into observations; may keep state between lines."""

    def feed(self, line: str) -> list[Observation]:
        """Parse one line.

        Raises:
            SourceFormatError: If the line is malformed.
        """

    def finish(self) -> list[Observation]:
        """Return observations still held when the input ends."""


class JsonLines:
    """A :class:`LineParser` for sensors that write one JSON object per line."""

    def __init__(self, parse: RecordParser) -> None:
        """Wrap a record parser.

        Args:
            parse: Parses one decoded JSON object.
        """
        self.parse = parse

    def feed(self, line: str) -> list[Observation]:
        """Decode one JSON line and parse it.

        Args:
            line: The line.

        Returns:
            The observation, or nothing for an ignored record type.

        Raises:
            SourceFormatError: If the line is not a JSON object or the record
                is malformed.
        """
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            msg = f"invalid JSON: {exc.msg}"
            raise SourceFormatError(msg) from exc
        if not isinstance(record, dict):
            msg = "top level is not a JSON object"
            raise SourceFormatError(msg)
        observation = self.parse(record)
        return [] if observation is None else [observation]

    def finish(self) -> list[Observation]:
        """Return nothing: JSON sources hold no state.

        Returns:
            An empty list.
        """
        return []


PARSERS: dict[Source, Callable[[], LineParser]] = {
    Source.ESLOGGER: lambda: JsonLines(eslogger.parse_record),
    Source.TETRAGON: lambda: JsonLines(tetragon.parse_record),
    Source.STRACE: StraceParser,
}
"""Factories of a fresh line parser per run, by source."""


@dataclass
class CollectStats:
    """Counters for one run, logged at the end.

    Attributes:
        lines: Input lines read (blank lines excluded).
        ignored: Lines that gave no observation: records of a type the
            collector does not use, or (strace) lines that only start a
            call or are held until a process is known.
        malformed: Lines that were not valid JSON or failed parsing.
        oversized: Lines longer than the limit.
        filtered: Observations dropped by the agent/sensitive-path filter.
        emitted: Events written.
    """

    lines: int = 0
    ignored: int = 0
    malformed: int = 0
    oversized: int = 0
    filtered: int = 0
    emitted: int = 0


def bounded_lines(stream: TextIO, max_chars: int) -> Iterator[str | None]:
    """Yield lines from ``stream`` without ever buffering more than ``max_chars``.

    Args:
        stream: Text input.
        max_chars: Longest accepted line, excluding the newline.

    Yields:
        Each line without its newline, or ``None`` for a line that was too
        long (its remainder is consumed and discarded).
    """
    while True:
        line = stream.readline(max_chars + 1)
        if not line:
            return
        if line.endswith("\n") or len(line) <= max_chars:
            yield line.rstrip("\r\n")
            continue
        while line and not line.endswith("\n"):
            line = stream.readline(max_chars + 1)
        yield None


class Collector:
    """Parse, attribute, filter and normalise one source's records."""

    def __init__(
        self,
        source: Source,
        engine: LineageEngine,
        host: HostContext,
        *,
        keep_all: bool = False,
        strict: bool = False,
    ) -> None:
        """Create a collector.

        Args:
            source: Which parser to use.
            engine: Lineage engine (holds the process table).
            host: Host name and user lookup for normalisation.
            keep_all: Emit every supported event, not only agent or
                sensitive-path ones.
            strict: Raise :class:`CollectError` on the first malformed line.
        """
        self.parser = PARSERS[source]()
        self.engine = engine
        self.host = host
        self.keep_all = keep_all
        self.strict = strict
        self.stats = CollectStats()

    def _malformed(self, number: int, reason: str, *, oversized: bool = False) -> None:
        if oversized:
            self.stats.oversized += 1
        else:
            self.stats.malformed += 1
        if self.strict:
            msg = f"line {number}: {reason}"
            raise CollectError(msg)
        logger.warning("skipping malformed line", extra={"line": number, "reason": reason})

    def _keep(self, observation: Observation, record: ProcessRecord, agent: bool) -> bool:
        if self.keep_all:
            return True
        target = observation.file
        if target is not None and any(
            self.engine.signatures.is_sensitive(path)
            for path in (target.path, target.target_path)
            if path is not None
        ):
            return True
        return agent and not self.engine.is_quiet(record.image)

    def handle(self, number: int, line: str) -> list[AgentWatchEvent]:
        """Process one input line.

        Args:
            number: 1-based line number, for diagnostics.
            line: The line without its newline.

        Returns:
            The events to emit (often none).

        Raises:
            CollectError: In strict mode, if the line is malformed.
        """
        try:
            observations = self.parser.feed(line)
        except SourceFormatError as exc:
            self._malformed(number, str(exc))
            return []
        if not observations:
            self.stats.ignored += 1
        return self._events(observations)

    def _events(self, observations: list[Observation]) -> list[AgentWatchEvent]:
        events = []
        for observation in observations:
            event = self._event(observation)
            if event is not None:
                events.append(event)
        return events

    def _event(self, observation: Observation) -> AgentWatchEvent | None:
        process = self.engine.observe(observation)
        if not observation.emits_event:
            return None
        attribution = self.engine.attribute(process)
        if not self._keep(observation, process, attribution is not None):
            self.stats.filtered += 1
            return None
        parent = self.engine.table.parent_of(process)
        return normalize(observation, attribution, parent.image if parent else None, self.host)

    def _write(self, events: list[AgentWatchEvent], out: TextIO) -> None:
        for event in events:
            out.write(event.to_json() + "\n")
            out.flush()
            self.stats.emitted += 1

    def run(self, lines: Iterable[str | None], out: TextIO) -> CollectStats:
        """Process every line and write kept events as NDJSON.

        Args:
            lines: Input lines (``None`` marks an oversized line), e.g. from
                :func:`bounded_lines`.
            out: Where to write events; flushed after each event so that a
                downstream shipper sees them immediately.

        Returns:
            The run's counters.

        Raises:
            CollectError: In strict mode, on the first malformed or
                oversized line.
        """
        for number, line in enumerate(lines, start=1):
            if line is None:
                self.stats.lines += 1
                self._malformed(number, "line exceeds the length limit", oversized=True)
                continue
            if not line.strip():
                continue
            self.stats.lines += 1
            self._write(self.handle(number, line), out)
        self._write(self._events(self.parser.finish()), out)
        return self.stats
