"""Reading MCP server declarations from agent config files."""

import json
from pathlib import Path

import pytest

from agentwatch.lineage import ConfiguredServer
from agentwatch.mcpconfig import (
    McpConfigError,
    discover_config_files,
    load_servers,
    servers_from_file,
)


def write_json(path: Path, data: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def test_claude_code_user_and_project_servers(tmp_path: Path) -> None:
    path = write_json(
        tmp_path / ".claude.json",
        {
            "mcpServers": {"fs": {"command": "/usr/local/bin/npx", "args": ["-y", "srv-fs"]}},
            "projects": {
                "/src/app": {
                    "mcpServers": {
                        "gh": {"type": "stdio", "command": "github-mcp-server", "args": ["stdio"]},
                        "remote": {"type": "http", "url": "https://mcp.example/"},
                    }
                },
                "/src/other": "not an object",
            },
        },
    )
    assert servers_from_file(path) == [
        ConfiguredServer("fs", "npx", ("-y", "srv-fs")),
        ConfiguredServer("gh", "github-mcp-server", ("stdio",)),
    ]


def test_codex_toml(tmp_path: Path) -> None:
    path = tmp_path / "config.toml"
    path.write_text('[mcp_servers.docs]\ncommand = "uvx"\nargs = ["mcp-docs"]\n', encoding="utf-8")
    assert servers_from_file(path) == [ConfiguredServer("docs", "uvx", ("mcp-docs",))]


def test_bad_entries_are_skipped(tmp_path: Path) -> None:
    path = write_json(
        tmp_path / "mcp.json",
        {
            "mcpServers": {
                "a": "string",
                "b": {"command": ""},
                "c": {"command": "x", "args": [1]},
                "d": {"command": "ok"},
            }
        },
    )
    assert servers_from_file(path) == [ConfiguredServer("d", "ok", ())]
    assert servers_from_file(write_json(tmp_path / "e.json", {"mcpServers": []})) == []


@pytest.mark.parametrize(
    ("name", "content"), [("a.json", "{"), ("b.toml", "= x"), ("c.json", "[]")]
)
def test_unparseable_files(tmp_path: Path, name: str, content: str) -> None:
    path = tmp_path / name
    path.write_text(content, encoding="utf-8")
    with pytest.raises(McpConfigError, match=str(path)):
        servers_from_file(path)


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(McpConfigError, match="file not found"):
        servers_from_file(tmp_path / "missing.json")


def test_discover_and_merge(tmp_path: Path) -> None:
    spec = {"mcpServers": {"fs": {"command": "npx", "args": ["srv"]}}}
    write_json(tmp_path / ".claude.json", spec)
    write_json(tmp_path / ".cursor" / "mcp.json", spec)
    found = discover_config_files(tmp_path)
    assert [p.name for p in found] == [".claude.json", "mcp.json"]
    assert load_servers(found) == [ConfiguredServer("fs", "npx", ("srv",))]
