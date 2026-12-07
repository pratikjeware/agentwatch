"""Read the MCP servers that agents are configured to launch.

README M1 asks the lineage engine to recognise MCP servers "listed in agent
MCP config files". Agents declare local (stdio) servers as a command plus
arguments, so a process whose command layer has exactly that command name and
those arguments is that server, whatever its package is called.

Supported layouts (all read-only, size-bounded):

* JSON with a top-level ``mcpServers`` object: Claude Desktop
  (``claude_desktop_config.json``), project ``.mcp.json``, Cursor
  (``~/.cursor/mcp.json``) and Gemini CLI (``~/.gemini/settings.json``).
* Claude Code's ``~/.claude.json``, which also nests ``mcpServers`` under
  ``projects.<path>``.
* TOML with ``[mcp_servers.<name>]`` tables: Codex (``~/.codex/config.toml``).

Remote servers (``url`` instead of ``command``) have no local process and are
skipped. The README planned to read these files through osquery; reading them
directly needs no extra daemon and gives the same data (ADR 0010).
"""

import json
import logging
import tomllib
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any

from agentwatch.fileio import FileInputError, read_text_bounded
from agentwatch.lineage import ConfiguredServer, command_basename

logger = logging.getLogger(__name__)

MAX_CONFIG_BYTES = 32 * 1024 * 1024
"""``~/.claude.json`` grows with project history; 32 MiB bounds it generously."""

DEFAULT_CONFIG_PATHS: tuple[str, ...] = (
    "~/.claude.json",
    "~/Library/Application Support/Claude/claude_desktop_config.json",
    "~/.config/Claude/claude_desktop_config.json",
    "~/.cursor/mcp.json",
    "~/.gemini/settings.json",
    "~/.codex/config.toml",
)
"""Per-user MCP config files read by ``agentwatch collect --mcp-config auto``."""


class McpConfigError(Exception):
    """Raised when an MCP config file cannot be read or parsed."""


def _servers_in(table: Any, origin: str) -> Iterator[ConfiguredServer]:
    if not isinstance(table, Mapping):
        return
    for name, spec in table.items():
        if not isinstance(spec, Mapping):
            continue
        command = spec.get("command")
        args = spec.get("args", [])
        if not isinstance(command, str) or not command:
            continue  # remote (url) server or malformed entry: no local process
        if not isinstance(args, list) or not all(isinstance(arg, str) for arg in args):
            logger.warning("skipping MCP server with non-string args", extra={"server": name})
            continue
        logger.debug("configured MCP server", extra={"server": name, "origin": origin})
        yield ConfiguredServer(name=str(name), command=command_basename(command), args=tuple(args))


def _parse(path: Path, text: str) -> Mapping[str, Any]:
    try:
        data = tomllib.loads(text) if path.suffix == ".toml" else json.loads(text)
    except (json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        msg = f"{path}: cannot parse MCP config: {exc}"
        raise McpConfigError(msg) from exc
    if not isinstance(data, Mapping):
        msg = f"{path}: top level must be an object"
        raise McpConfigError(msg)
    return data


def servers_from_file(path: Path) -> list[ConfiguredServer]:
    """Return the local MCP servers declared in one config file.

    Args:
        path: A JSON or TOML config file.

    Returns:
        Declared servers, de-duplicated, in file order.

    Raises:
        McpConfigError: If the file is too large, not UTF-8 or not parseable.
    """
    try:
        text = read_text_bounded(path, MAX_CONFIG_BYTES)
    except FileInputError as exc:
        raise McpConfigError(str(exc)) from exc
    data = _parse(path, text)
    found = list(_servers_in(data.get("mcpServers"), str(path)))
    found += _servers_in(data.get("mcp_servers"), str(path))
    projects = data.get("projects")
    if isinstance(projects, Mapping):
        for project in projects.values():
            if isinstance(project, Mapping):
                found += _servers_in(project.get("mcpServers"), str(path))
    return list(dict.fromkeys(found))


def discover_config_files(home: Path) -> list[Path]:
    """List the default per-user MCP config files that exist under ``home``.

    Args:
        home: The user's home directory.

    Returns:
        Existing files from :data:`DEFAULT_CONFIG_PATHS`.
    """
    paths = [home / entry.removeprefix("~/") for entry in DEFAULT_CONFIG_PATHS]
    return [path for path in paths if path.is_file()]


def load_servers(paths: list[Path]) -> list[ConfiguredServer]:
    """Load and merge servers from several config files.

    Args:
        paths: Config files to read.

    Returns:
        All declared servers, de-duplicated.

    Raises:
        McpConfigError: If any file cannot be read or parsed.
    """
    servers: list[ConfiguredServer] = []
    for path in paths:
        servers += servers_from_file(path)
    return list(dict.fromkeys(servers))
