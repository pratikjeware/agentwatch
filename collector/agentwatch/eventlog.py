"""Append-only NDJSON event logs shared by the hook logger and mcp-tap.

Several writers append to the same file at once: Claude Code runs hooks for
parallel tool calls concurrently, and every MCP server has its own mcp-tap.
Each event is written with one ``write`` call while holding an exclusive
``flock``, so lines never interleave.

The log is evidence, so it is opened defensively:

* the directory is created ``0700`` and the file ``0600`` (tool inputs can
  contain personal data even after redaction);
* ``O_NOFOLLOW`` refuses a symlink at the log path, so a process that swaps
  the file for a link (to ``/dev/null`` or another user's file) makes the
  write fail loudly instead of silently redirecting it.
"""

import fcntl
import os
from pathlib import Path
from types import TracebackType
from typing import Self

from agentwatch.schema import AgentWatchEvent

AGENTWATCH_DIR = Path("~/.agentwatch")
"""Default directory for agent-native logs (expanded at run time)."""


class EventLogError(Exception):
    """Raised when an event log cannot be opened or written."""


def default_path(name: str) -> Path:
    """Return ``~/.agentwatch/<name>`` with ``~`` expanded.

    Args:
        name: File name, e.g. ``hooks.ndjson``.

    Returns:
        The absolute path.
    """
    return (AGENTWATCH_DIR / name).expanduser()


class EventLog:
    """An open, locked-per-write NDJSON log file.

    Example:
        >>> with EventLog(default_path("hooks.ndjson")) as log:  # doctest: +SKIP
        ...     log.write(event)
    """

    def __init__(self, path: Path) -> None:
        """Open (and create if needed) the log for appending.

        Args:
            path: The log file.

        Raises:
            EventLogError: If the directory or file cannot be created or
                opened, or the path is a symlink.
        """
        self.path = path
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self._fd = os.open(
                path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600
            )
        except OSError as exc:
            msg = f"{path}: cannot open event log: {exc.strerror}"
            raise EventLogError(msg) from exc

    def write(self, event: AgentWatchEvent) -> None:
        """Append one event as a JSON line.

        Args:
            event: The event.

        Raises:
            EventLogError: If the write fails or is short.
        """
        data = (event.to_json() + "\n").encode("utf-8")
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX)
            try:
                written = os.write(self._fd, data)
            finally:
                fcntl.flock(self._fd, fcntl.LOCK_UN)
        except OSError as exc:
            msg = f"{self.path}: cannot write event: {exc.strerror}"
            raise EventLogError(msg) from exc
        if written != len(data):
            msg = f"{self.path}: short write ({written} of {len(data)} bytes)"
            raise EventLogError(msg)

    def close(self) -> None:
        """Close the file descriptor."""
        os.close(self._fd)

    def __enter__(self) -> Self:
        """Return the open log."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the log."""
        self.close()
