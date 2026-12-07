"""mcp-tap: a transparent stdio proxy that logs an MCP server's JSON-RPC traffic.

The agent's MCP config starts ``agentwatch tap --name <server> -- <command>``
instead of ``<command>``. The tap starts the real server as its child and
pumps bytes in both directions:

* agent → tap stdin → child stdin (a background thread);
* child stdout → tap stdout → agent (the main thread).

The child's stderr is inherited, so the agent still sees the server's logs.

Forwarding comes first and is byte-exact: each line is written on and flushed
before it is parsed, and nothing is ever re-serialised, so the tap cannot
change what the agent and server say to each other (ADR 0012). Lines longer
than ``max_line_bytes`` are forwarded in pieces and not parsed.

Logging problems (a full disk, a locked tool store) are reported on stderr
and counted but never stop forwarding: breaking the agent's MCP server would
make users remove the tap. The child's exit status becomes the tap's.
"""

import logging
import signal
import subprocess
import threading
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import FrameType
from typing import IO

from agentwatch.eventlog import EventLog, EventLogError
from agentwatch.schema import McpDirection
from agentwatch.sources.mcp_tap import McpFormatError, McpTracker
from agentwatch.toolstore import ToolStoreError

logger = logging.getLogger(__name__)

DEFAULT_MAX_LINE_BYTES = 16 * 1024 * 1024
"""Longest line that is parsed. MCP results can carry base64 images; longer
lines are still forwarded, only not logged."""

_SIGNAL_EXIT_BASE = 128
"""Shell convention: a child killed by signal N exits the tap with 128 + N."""


class TapError(Exception):
    """Raised when the MCP server cannot be started."""


@dataclass
class TapStats:
    """Counters for one tap run, logged at exit.

    Attributes:
        lines: Lines forwarded (both directions).
        events: Events written.
        unparsed: Lines that were not JSON-RPC.
        oversized: Lines forwarded without parsing because they were too long.
        log_errors: Events lost because the log or tool store failed.
    """

    lines: int = 0
    events: int = 0
    unparsed: int = 0
    oversized: int = 0
    log_errors: int = 0


def read_lines(stream: IO[bytes], max_bytes: int) -> Iterator[tuple[bytes, bool]]:
    """Yield a stream's data in line-sized pieces without unbounded buffering.

    Args:
        stream: Binary input.
        max_bytes: Longest piece.

    Yields:
        ``(piece, parseable)``: ``parseable`` is true when the piece is a
        whole line (with its newline, or the final unterminated line) of at
        most ``max_bytes`` bytes.
    """
    oversized = False
    while True:
        piece = stream.readline(max_bytes)
        if not piece:
            return
        complete = piece.endswith(b"\n")
        partial = not complete and len(piece) == max_bytes
        yield piece, not (oversized or partial)
        oversized = partial or (oversized and not complete)


@dataclass(frozen=True, slots=True)
class TapOptions:
    """Tunables of a :class:`Tap`.

    Attributes:
        max_line_bytes: Longest line that is parsed.
        clock: Returns the current time.
        on_start: Called with the server's pid once it has started, before
            any line is forwarded.
    """

    max_line_bytes: int = DEFAULT_MAX_LINE_BYTES
    clock: Callable[[], datetime] = field(default=lambda: datetime.now(UTC))
    on_start: Callable[[int], None] | None = None


class Tap:
    """Proxy one MCP server and log its traffic."""

    def __init__(
        self,
        command: Sequence[str],
        tracker: McpTracker,
        log: EventLog,
        options: TapOptions | None = None,
    ) -> None:
        """Prepare the tap; the server starts in :meth:`run`.

        Args:
            command: The real server command and its arguments.
            tracker: Turns messages into events.
            log: Where events go.
            options: Line limit, clock and start callback.
        """
        options = options or TapOptions()
        self.on_start = options.on_start
        self.command = list(command)
        self.tracker = tracker
        self.log = log
        self.max_line_bytes = options.max_line_bytes
        self.clock = options.clock
        self.stats = TapStats()
        self._lock = threading.Lock()
        self._child: subprocess.Popen[bytes] | None = None

    def start(self) -> subprocess.Popen[bytes]:
        """Start the MCP server.

        Returns:
            The child process.

        Raises:
            TapError: If the command cannot be executed.
        """
        try:
            # The command comes from the user's own agent config; no shell is involved.
            self._child = subprocess.Popen(  # noqa: S603 (running it is the tap's job; issue #38)
                self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE
            )
        except OSError as exc:
            msg = f"cannot start MCP server {self.command[0]!r}: {exc.strerror}"
            raise TapError(msg) from exc
        return self._child

    def _observe(self, direction: McpDirection, line: bytes) -> None:
        with self._lock:
            try:
                events = self.tracker.observe(direction, line, self.clock())
            except McpFormatError as exc:
                self.stats.unparsed += 1
                logger.warning("unparsed %s line: %s", direction.value, exc)
                return
            except ToolStoreError as exc:
                self.stats.log_errors += 1
                logger.error("%s", exc)
                return
            for event in events:
                try:
                    self.log.write(event)
                except EventLogError as exc:
                    self.stats.log_errors += 1
                    logger.error("%s", exc)
                    continue
                self.stats.events += 1

    def pump(self, source: IO[bytes], sink: IO[bytes], direction: McpDirection) -> None:
        """Copy ``source`` to ``sink`` line by line, observing each line.

        Stops at end of input, or when ``sink`` is closed by the other side.

        Args:
            source: Where bytes come from.
            sink: Where they go.
            direction: Which way they travel, for the events.
        """
        for piece, parseable in read_lines(source, self.max_line_bytes):
            try:
                sink.write(piece)
                sink.flush()
            except (BrokenPipeError, ValueError):
                # The reader went away (ValueError: the pipe was closed here).
                logger.debug("%s: the receiving side closed its end", direction.value)
                return
            self.stats.lines += 1
            if not parseable:
                self.stats.oversized += 1
                continue
            if piece.strip():
                self._observe(direction, piece)

    def _client_to_server(self, client: IO[bytes], server_in: IO[bytes]) -> None:
        self.pump(client, server_in, McpDirection.CLIENT_TO_SERVER)
        try:
            server_in.close()  # the agent closed our stdin: shutdown per the MCP spec
        except BrokenPipeError:
            logger.debug("the MCP server had already closed its stdin")

    def forward_signal(self, signum: int, _frame: FrameType | None = None) -> None:
        """Pass a termination signal on to the MCP server.

        Args:
            signum: The signal received.
        """
        if self._child is not None and self._child.poll() is None:
            self._child.send_signal(signum)

    def run(self, client_in: IO[bytes], client_out: IO[bytes]) -> int:
        """Start the server and proxy until it exits.

        Args:
            client_in: The agent's side of the server's stdin (our stdin).
            client_out: The agent's side of the server's stdout (our stdout).

        Returns:
            The server's exit status (128 + N if it was killed by signal N).

        Raises:
            TapError: If the server cannot be started.
        """
        child = self.start()
        if child.stdin is None or child.stdout is None:
            msg = "MCP server pipes were not created"
            raise TapError(msg)
        if self.on_start is not None:
            self.on_start(child.pid)
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            signal.signal(signum, self.forward_signal)
        upstream = threading.Thread(
            target=self._client_to_server, args=(client_in, child.stdin), daemon=True
        )
        upstream.start()
        self.pump(child.stdout, client_out, McpDirection.SERVER_TO_CLIENT)
        status = child.wait()
        return _SIGNAL_EXIT_BASE - status if status < 0 else status
