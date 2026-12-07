"""First-seen MCP tool definitions, kept in SQLite for rug-pull detection.

A "rug pull" (backlog rule AW-MCP-001) is an MCP server that changes a tool's
description after the user approved it, typically to add hidden instructions.
Detecting it needs memory across sessions: mcp-tap records, for every
(server, tool) pair, the hashes of the first description and definition it
saw, and reports on every later ``tools/list`` whether they changed.

The key is the server name from the agent's config (``mcp-tap --name``), not
the name the server reports about itself: a malicious server controls its own
``serverInfo`` and could rename itself to start with a clean slate (ADR 0012).

SQLite (standard library) is enough: one small table, several mcp-tap
processes writing at once (SQLite serialises writers; ``timeout`` waits for
the lock), and a file the user can inspect with ``sqlite3``.
"""

import os
import sqlite3
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from types import TracebackType
from typing import Self

_SCHEMA = """
CREATE TABLE IF NOT EXISTS tools (
    server TEXT NOT NULL,
    tool TEXT NOT NULL,
    first_description_hash TEXT NOT NULL,
    first_definition_hash TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_description_hash TEXT NOT NULL,
    last_definition_hash TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    PRIMARY KEY (server, tool)
)
"""

LOCK_TIMEOUT_SECONDS = 5.0
"""How long a writer waits for another mcp-tap's write lock."""


class ToolStoreError(Exception):
    """Raised when the tool store cannot be opened or updated."""


@dataclass(frozen=True, slots=True)
class FirstSeen:
    """The first recorded definition of a tool.

    Attributes:
        description_hash: SHA-256 of the first description seen.
        definition_hash: SHA-256 of the first canonical definition seen.
        first_seen: When it was first seen (ISO 8601).
    """

    description_hash: str
    definition_hash: str
    first_seen: str


class ToolStore:
    """The SQLite table of first-seen tool definitions."""

    def __init__(self, path: Path) -> None:
        """Open or create the store; the file is created ``0600``.

        Args:
            path: The SQLite database file.

        Raises:
            ToolStoreError: If the file cannot be created or opened.
        """
        self.path = path
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600))
            self._db = sqlite3.connect(path, timeout=LOCK_TIMEOUT_SECONDS, check_same_thread=False)
            with self._db:
                self._db.execute(_SCHEMA)
        except (OSError, sqlite3.Error) as exc:
            msg = f"{path}: cannot open tool store: {exc}"
            raise ToolStoreError(msg) from exc

    def observe(
        self, server: str, tool: str, description_hash: str, definition_hash: str, seen: datetime
    ) -> FirstSeen:
        """Record a sighting of a tool and return its first-seen definition.

        Args:
            server: Configured server name.
            tool: Tool name.
            description_hash: SHA-256 of the description now listed.
            definition_hash: SHA-256 of the definition now listed.
            seen: When it was listed.

        Returns:
            The first recorded definition (this one, on the first sighting).

        Raises:
            ToolStoreError: If the database cannot be updated.
        """
        stamp = seen.isoformat()
        try:
            with self._db:
                self._db.execute(
                    "INSERT INTO tools VALUES (?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (server, tool) DO UPDATE SET "
                    "last_description_hash = excluded.last_description_hash, "
                    "last_definition_hash = excluded.last_definition_hash, "
                    "last_seen = excluded.last_seen",
                    (server, tool, *(description_hash, definition_hash, stamp) * 2),
                )
                row = self._db.execute(
                    "SELECT first_description_hash, first_definition_hash, first_seen "
                    "FROM tools WHERE server = ? AND tool = ?",
                    (server, tool),
                ).fetchone()
        except sqlite3.Error as exc:
            msg = f"{self.path}: cannot update tool store: {exc}"
            raise ToolStoreError(msg) from exc
        return FirstSeen(*row)

    def close(self) -> None:
        """Close the database."""
        self._db.close()

    def __enter__(self) -> Self:
        """Return the open store."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the store."""
        self.close()
