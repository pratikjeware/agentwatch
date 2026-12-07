"""Signature file loading, command layers and sensitive-path globs."""

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest

from agentwatch.lineage import LineageEngine
from agentwatch.signatures import (
    MAX_LAYERS,
    CommandLayer,
    Matcher,
    McpNameFrom,
    McpSignature,
    SignatureError,
    Signatures,
    command_layers,
    default_signatures_path,
    glob_to_regex,
    load_signatures,
    mcp_server_name,
)
from agentwatch.telemetry import ProcessImage
from tests.conftest import write_yaml

T0 = datetime(2026, 12, 5, tzinfo=UTC)


@pytest.fixture(scope="module")
def sigs() -> Signatures:
    return load_signatures(default_signatures_path())


def image(exe: str, *args: str) -> ProcessImage:
    return ProcessImage(pid=1, start_time=T0, executable=exe, args=(exe, *args))


def names(layers: list[CommandLayer]) -> list[str]:
    return [layer.name for layer in layers]


def test_default_file_loads(sigs: Signatures) -> None:
    assert {a.name for a in sigs.agents} >= {
        "claude_code",
        "cursor",
        "gemini_cli",
        "aider",
        "codex",
    }
    assert sigs.mcp_servers
    assert sigs.sensitive_paths
    assert sigs.interpreters


def test_layers_peel_env_and_node(sigs: Signatures) -> None:
    layers = command_layers(image("/usr/bin/env", "node", "/opt/bin/npx", "-y", "pkg"), sigs)
    assert names(layers) == ["env", "node", "npx"]
    assert layers[-1].args == ("-y", "pkg")


def test_layers_python_module(sigs: Signatures) -> None:
    layers = command_layers(image("/usr/bin/python3.12", "-m", "aider", "--yes"), sigs)
    assert names(layers) == ["python3.12", "aider"]


def test_layers_env_assignments_are_skipped(sigs: Signatures) -> None:
    layers = command_layers(image("/usr/bin/env", "FOO=1", "node", "/x/cli.js"), sigs)
    assert names(layers) == ["env", "node", "cli.js"]


def test_layers_argv0_differs_from_executable(sigs: Signatures) -> None:
    exe = "/home/dev/.local/share/claude/versions/2.1.335"
    layers = command_layers(
        ProcessImage(pid=1, start_time=T0, executable=exe, args=("claude", "-p", "hi")), sigs
    )
    assert names(layers) == ["2.1.335", "claude"]


def test_layers_without_args_use_executable(sigs: Signatures) -> None:
    layers = command_layers(ProcessImage(pid=1, start_time=T0, executable="/bin/ls"), sigs)
    assert layers == [CommandLayer("ls", ())]


def test_layers_interpreter_without_operand(sigs: Signatures) -> None:
    assert names(command_layers(image("/usr/bin/node", "--version"), sigs)) == ["node"]


def test_layers_are_bounded(sigs: Signatures) -> None:
    hostile = image("/usr/bin/env", *(["env"] * 50))
    assert len(command_layers(hostile, sigs)) == MAX_LAYERS


def test_matcher_conditions_all_apply(sigs: Signatures) -> None:
    proc = image("/opt/node", "/lib/@anthropic-ai/claude-code/cli.js")
    layers = command_layers(proc, sigs)
    assert Matcher(command="node", arg_regex="claude-code").match(proc, layers) is not None
    assert Matcher(command="node", arg_regex="gemini").match(proc, layers) is None
    assert Matcher(command_regex="no.*").match(proc, layers) is not None
    assert Matcher(command_regex="od").match(proc, layers) is None
    assert Matcher(executable_regex="^/opt/").match(proc, layers) is not None
    assert Matcher(executable_regex="^/usr/").match(proc, layers) is None


def test_matcher_needs_a_condition() -> None:
    with pytest.raises(ValueError, match="at least one condition"):
        Matcher()


def test_matcher_rejects_bad_regex() -> None:
    with pytest.raises(ValueError, match="invalid regular expression"):
        Matcher(arg_regex="(")


@pytest.mark.parametrize(
    ("arg", "expected"),
    [
        ("@scope/server-x@1.2.3", "@scope/server-x"),
        ("@scope/server-x", "@scope/server-x"),
        ("mcp-server-git==0.6", "mcp-server-git"),
        ("plain", "plain"),
    ],
)
def test_server_name_strips_versions(arg: str, expected: str) -> None:
    sig = McpSignature(match=Matcher(command="npx"))
    assert mcp_server_name(CommandLayer("npx", ("-y", arg)), sig) == expected


def test_server_name_from_command_or_missing_operand() -> None:
    by_command = McpSignature(match=Matcher(command="x"), name_from=McpNameFrom.COMMAND)
    assert mcp_server_name(CommandLayer("github-mcp-server", ()), by_command) == "github-mcp-server"
    by_arg = McpSignature(match=Matcher(command="npx"))
    assert mcp_server_name(CommandLayer("npx", ("-y",)), by_arg) is None


@pytest.mark.parametrize(
    ("path", "sensitive"),
    [
        ("/Users/dev/.aws/credentials", True),
        ("/home/dev/.ssh/id_ed25519", True),
        ("/root/.kube/config", True),
        ("/Users/dev/src/app/.env", True),
        ("/Users/dev/src/app/.env.production", True),
        ("/etc/shadow", True),
        ("/Users/dev/.claude/settings.json", True),
        ("/tmp/.ssh/id_rsa", False),
        ("/Users/dev/src/app/main.py", False),
        ("/Users/dev/.aws/credentials.bak", False),
        ("/Users/dev/.environment", False),
    ],
)
def test_sensitive_paths(sigs: Signatures, path: str, sensitive: bool) -> None:
    assert sigs.is_sensitive(path) is sensitive


def test_glob_is_literal_except_wildcards() -> None:
    pattern = glob_to_regex("/a/b.c?d*")
    assert re.fullmatch(pattern, "/a/b.cXd/anything")
    assert not re.fullmatch(pattern, "/a/bXcXd")


def test_empty_lists_never_match() -> None:
    minimal = Signatures.model_validate({"agents": [{"name": "x", "match": [{"command": "x"}]}]})
    assert not minimal.is_sensitive("/etc/shadow")
    assert not minimal.is_interpreter("node")


def test_duplicate_agent_names_rejected(tmp_path: Path) -> None:
    agent = {"name": "x", "match": [{"command": "x"}]}
    path = write_yaml(tmp_path / "s.yaml", {"agents": [agent, agent]})
    with pytest.raises(SignatureError, match="duplicate agent signature names: x"):
        load_signatures(path)


def test_invalid_file_reports_location(tmp_path: Path) -> None:
    path = write_yaml(tmp_path / "s.yaml", {"agents": [{"name": "Bad Name", "match": []}]})
    with pytest.raises(SignatureError, match=r"agents\.0\.name"):
        load_signatures(path)


def test_bad_interpreter_regex_rejected(tmp_path: Path) -> None:
    data = {"interpreters": ["("], "agents": [{"name": "x", "match": [{"command": "x"}]}]}
    with pytest.raises(SignatureError, match="invalid regular expression"):
        load_signatures(write_yaml(tmp_path / "s.yaml", data))


def test_missing_file(tmp_path: Path) -> None:
    with pytest.raises(SignatureError, match="file not found"):
        load_signatures(tmp_path / "nope.yaml")


@pytest.mark.parametrize(
    ("args", "expected"),
    [
        (("tap", "--name", "github", "--", "npx", "x"), "github"),
        (("tap", "--name=github", "--", "npx"), "github"),
        (("tap", "--", "npx", "--name", "evil"), None),  # after -- it is the server's option
        (("tap", "--name"), None),
        (("tap", "--name", ""), None),
        (("tap", "--name="), None),
    ],
)
def test_server_name_from_option(args: tuple[str, ...], expected: str | None) -> None:
    sig = McpSignature(match=Matcher(command="agentwatch"), name_from="option", option="--name")
    assert mcp_server_name(CommandLayer("agentwatch", args), sig) == expected


def test_option_and_name_from_must_agree() -> None:
    with pytest.raises(ValueError, match="'option' is required"):
        McpSignature(match=Matcher(command="x"), name_from=McpNameFrom.OPTION)
    with pytest.raises(ValueError, match="'option' is required"):
        McpSignature(match=Matcher(command="x"), option="--name")


def test_tapped_server_keeps_its_configured_name(sigs: Signatures) -> None:
    venv = "/Users/dev/agentwatch/.venv/bin"
    tap = image(f"{venv}/python3", f"{venv}/agentwatch", "tap", "--name", "github", "--", "npx")
    assert LineageEngine(sigs).mcp_server(tap) == "github"
