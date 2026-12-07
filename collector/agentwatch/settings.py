"""Typed runtime settings for the collector (``pydantic-settings``).

Settings come from, in increasing precedence: the defaults below, a ``.env``
file in the working directory, ``AGENTWATCH_*`` environment variables, and
finally command-line options. ``.env.example`` lists every variable. None of
them is a secret.
"""

from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from agentwatch.collect import DEFAULT_MAX_LINE_CHARS
from agentwatch.lineage import DEFAULT_MAX_PROCESSES


class Settings(BaseSettings):
    """Collector settings.

    Attributes:
        signatures: Lineage signature YAML; ``None`` uses the file shipped in
            the package (``agentwatch/data/lineage.yaml``).
        host_name: Value for ``host.name``; ``None`` uses the system host
            name (Tetragon events carry their own ``node_name``).
        max_line_chars: Longest accepted input line, in characters.
        max_processes: Bound on the lineage process table.
    """

    model_config = SettingsConfigDict(
        env_prefix="AGENTWATCH_", env_file=".env", env_file_encoding="utf-8", extra="ignore"
    )

    signatures: Path | None = None
    host_name: str | None = Field(default=None, min_length=1)
    max_line_chars: int = Field(default=DEFAULT_MAX_LINE_CHARS, ge=1024, le=64 * 1024 * 1024)
    max_processes: int = Field(default=DEFAULT_MAX_PROCESSES, ge=128, le=4 * 1024 * 1024)
