"""Normaliser details not covered by the pipeline tests."""

from datetime import UTC, datetime

from agentwatch.lineage import Attribution
from agentwatch.normalize import HostContext, command_line, normalize
from agentwatch.schema import EventCategory, EventSource, HostOS
from agentwatch.telemetry import NetworkTarget, Observation, ProcessImage

T0 = datetime(2026, 12, 5, 10, tzinfo=UTC)
HOST = HostContext(name="mbp", resolve_user=lambda _uid: None)


def observation(process: ProcessImage, parent: ProcessImage | None = None) -> Observation:
    return Observation(
        timestamp=T0,
        source=EventSource.TETRAGON,
        host_os=HostOS.LINUX,
        category=EventCategory.NETWORK,
        action="connect",
        process=process,
        parent=parent,
        network=NetworkTarget(ip="2001:db8::1", port=None),
    )


def test_command_line_quotes_arguments() -> None:
    assert (
        command_line(("curl", "-d", "a b", "https://x/?q=1&r"))
        == "curl -d 'a b' 'https://x/?q=1&r'"
    )
    assert command_line(None) is None
    assert command_line(()) is None


def test_parent_from_observation_and_unknown_user() -> None:
    parent = ProcessImage(pid=1, start_time=T0, executable="/sbin/init")
    child = ProcessImage(pid=2, start_time=T0, executable="/usr/bin/curl", uid=1000)
    event = normalize(observation(child, parent), None, None, HOST)
    assert event.process is not None
    assert event.process.ppid == 1
    assert event.process.parent is not None
    assert event.process.parent.name == "init"
    assert event.user is not None
    assert event.user.name is None
    assert event.destination is not None
    assert event.destination.port is None
    assert event.host.name == "mbp"


def test_parent_pid_only_and_mcp_attribution() -> None:
    child = ProcessImage(pid=5, start_time=T0, executable="/bin/sh", ppid=4)
    attribution = Attribution("claude_code", "claude_code-1-x", 3, 1, "github")
    event = normalize(observation(child), attribution, None, HOST)
    assert event.process is not None
    assert event.process.parent is not None
    assert event.process.parent.pid == 4
    assert event.process.parent.name is None
    assert event.user is None
    assert event.agent is not None
    assert event.agent.mcp_server == "github"
    assert '"@timestamp":"2026-12-05T10:00:00Z"' in event.to_json()


def test_no_parent_at_all() -> None:
    lone = ProcessImage(pid=9, start_time=T0, executable="/bin/sh")
    event = normalize(observation(lone), None, None, HOST)
    assert event.process is not None
    assert event.process.parent is None
    assert event.process.ppid is None


def test_code_signature_is_kept() -> None:
    signed = ProcessImage(
        pid=3, start_time=T0, executable="/usr/bin/curl", signing_id="com.apple.curl"
    )
    event = normalize(observation(signed), None, None, HOST)
    assert event.process is not None
    assert event.process.code_signature is not None
    assert event.process.code_signature.signing_id == "com.apple.curl"
    assert event.process.code_signature.team_id is None
