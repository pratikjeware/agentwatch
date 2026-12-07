"""eslogger and Tetragon record parsers."""

import re
from typing import Any

import pytest

from agentwatch.schema import EventCategory, EventSource, FileOperation, HostOS
from agentwatch.sources import eslogger, tetragon
from agentwatch.sources.fields import SourceFormatError, string_list, timestamp
from agentwatch.telemetry import Lifecycle
from tests.sensors import (
    es_exec,
    es_fork,
    es_message,
    es_open,
    es_process,
    tg_exec,
    tg_kprobe,
    tg_process,
)


def zsh() -> dict[str, Any]:
    """A fresh process object (tests mutate records, so never share one)."""
    return es_process(400, "/bin/zsh", ppid=300, start=3, signing_id="com.apple.zsh")


# --- eslogger ---------------------------------------------------------------


def test_es_exec_uses_target_and_args() -> None:
    target = es_process(400, "/bin/ls", ppid=300, start=3, signing_id="com.apple.ls")
    result = eslogger.parse_record(es_exec(zsh(), target, ["ls", "-la"], 4))
    assert result is not None
    assert (result.category, result.action, result.lifecycle) == (
        EventCategory.PROCESS,
        "exec",
        Lifecycle.EXEC,
    )
    assert result.source is EventSource.ESLOGGER
    assert result.host_os is HostOS.MACOS
    assert result.process.executable == "/bin/ls"
    assert result.process.args == ("ls", "-la")
    assert result.process.ppid == 300
    assert result.process.uid == 501
    assert result.process.signing_id == "com.apple.ls"
    assert result.process.team_id is None


def test_es_fork_child_and_parent() -> None:
    child = es_process(401, "/bin/zsh", ppid=400, start=5)
    result = eslogger.parse_record(es_fork(zsh(), child, 5))
    assert result is not None
    assert result.lifecycle is Lifecycle.FORK
    assert result.process.pid == 401
    assert result.parent is not None
    assert result.parent.pid == 400
    assert not result.emits_event


def test_es_exit() -> None:
    result = eslogger.parse_record(es_message(zsh(), "exit", {"stat": 0}, 9))
    assert result is not None
    assert result.lifecycle is Lifecycle.EXIT
    assert not result.emits_event


@pytest.mark.parametrize(("write", "operation"), [(False, "read"), (True, "write")])
def test_es_open_read_or_write(write: bool, operation: str) -> None:
    result = eslogger.parse_record(es_open(zsh(), "/Users/dev/.aws/credentials", 6, write=write))
    assert result is not None
    assert result.category is EventCategory.FILE
    assert result.file is not None
    assert result.file.path == "/Users/dev/.aws/credentials"
    assert result.file.operation.value == operation


def _file(path: str) -> dict[str, Any]:
    return {"path": path, "path_truncated": False}


@pytest.mark.parametrize(
    ("name", "payload", "action", "path", "operation", "target"),
    [
        ("write", {"target": _file("/tmp/a")}, "write", "/tmp/a", FileOperation.WRITE, None),
        (
            "create",
            {
                "destination_type": 1,
                "destination": {"new_path": {"dir": _file("/tmp/"), "filename": "b", "mode": 420}},
            },
            "create",
            "/tmp/b",
            FileOperation.CREATE,
            None,
        ),
        (
            "create",
            {"destination_type": 0, "destination": {"existing_file": _file("/tmp/c")}},
            "create",
            "/tmp/c",
            FileOperation.CREATE,
            None,
        ),
        (
            "rename",
            {
                "source": _file("/tmp/d"),
                "destination_type": 1,
                "destination": {"new_path": {"dir": _file("/tmp"), "filename": "e"}},
            },
            "rename",
            "/tmp/d",
            FileOperation.RENAME,
            "/tmp/e",
        ),
        (
            "unlink",
            {"target": _file("/tmp/f"), "parent_dir": _file("/tmp")},
            "unlink",
            "/tmp/f",
            FileOperation.DELETE,
            None,
        ),
    ],
)
def test_es_file_events(
    name: str,
    payload: dict[str, Any],
    action: str,
    path: str,
    operation: FileOperation,
    target: str | None,
) -> None:
    result = eslogger.parse_record(es_message(zsh(), name, payload, 7))
    assert result is not None
    assert result.action == action
    assert result.file is not None
    assert (result.file.path, result.file.operation, result.file.target_path) == (
        path,
        operation,
        target,
    )


def test_es_unsupported_event_is_ignored() -> None:
    assert eslogger.parse_record(es_message(zsh(), "close", {"modified": False}, 1)) is None


@pytest.mark.parametrize(
    ("mutate", "message"),
    [
        (lambda r: r.pop("event"), "event: expected an object"),
        (lambda r: r["event"].update({"exit": {}}), "exactly one event payload"),
        (lambda r: r["process"].pop("start_time"), "process.start_time"),
        (lambda r: r["process"]["audit_token"].update(pid=-1), "process.audit_token.pid"),
        (lambda r: r["process"]["executable"].update(path=""), "process.executable.path"),
        (lambda r: r.update(time="yesterday"), "time: not an RFC 3339 timestamp"),
        (lambda r: r.update(time="2026-12-05T10:00:00"), "time: timestamp has no timezone"),
        (lambda r: r["process"].update(signing_id=7), "process.signing_id: expected a string"),
        (lambda r: r["event"]["open"].update(fflag=True), "event.open.fflag"),
    ],
)
def test_es_malformed_records(mutate: Any, message: str) -> None:
    record = es_open(zsh(), "/tmp/x", 1)
    mutate(record)
    with pytest.raises(SourceFormatError, match=re.escape(message)):
        eslogger.parse_record(record)


def test_es_exec_args_must_be_strings() -> None:
    record = es_exec(zsh(), zsh(), ["zsh"], 1)
    record["event"]["exec"]["args"] = ["zsh", 3]
    with pytest.raises(SourceFormatError, match=r"event\.exec\.args"):
        eslogger.parse_record(record)


def test_fields_helpers() -> None:
    assert string_list({}, "args") is None
    assert timestamp({"t": "2026-12-05T10:00:00.123456789Z"}, "t").microsecond == 123456


# --- Tetragon ---------------------------------------------------------------

BASH = tg_process(900, "/usr/bin/bash", start=1)
CURL = tg_process(901, "/usr/bin/curl", "-sS https://example.com", start=2)


def test_tg_exec_with_parent() -> None:
    result = tetragon.parse_record(tg_exec(CURL, BASH, 2))
    assert result is not None
    assert result.lifecycle is Lifecycle.EXEC
    assert result.source is EventSource.TETRAGON
    assert result.host_os is HostOS.LINUX
    assert result.process.args == ("/usr/bin/curl", "-sS", "https://example.com")
    assert result.process.ppid == 900
    assert result.process.uid == 1000
    assert result.parent is not None
    assert result.parent.executable == "/usr/bin/bash"
    assert result.host_name == "lab-vm"


def test_tg_exec_without_parent_or_arguments() -> None:
    result = tetragon.parse_record(tg_exec(tg_process(1, "/sbin/init"), None, 0))
    assert result is not None
    assert result.process.args == ("/sbin/init",)
    assert result.process.ppid is None


def test_tg_exit() -> None:
    record = {
        "process_exit": {"process": CURL, "parent": BASH, "status": 0},
        "time": "2026-12-05T10:00:03Z",
    }
    result = tetragon.parse_record(record)
    assert result is not None
    assert result.lifecycle is Lifecycle.EXIT


def test_tg_tcp_connect() -> None:
    sock = {
        "sock_arg": {
            "family": "AF_INET",
            "type": "SOCK_STREAM",
            "protocol": "IPPROTO_TCP",
            "saddr": "10.0.0.5",
            "daddr": "93.184.215.14",
            "sport": 51234,
            "dport": 443,
            "cookie": "1",
            "state": "TCP_SYN_SENT",
        }
    }
    result = tetragon.parse_record(tg_kprobe(CURL, BASH, "tcp_connect", [sock], 3))
    assert result is not None
    assert result.category is EventCategory.NETWORK
    assert result.action == "connect"
    assert result.network is not None
    assert (result.network.ip, result.network.port) == ("93.184.215.14", 443)


def test_tg_file_open() -> None:
    args = [{"file_arg": {"path": "/home/dev/.aws/credentials", "permission": "-rw-------"}}]
    result = tetragon.parse_record(tg_kprobe(CURL, BASH, "security_file_open", args, 3))
    assert result is not None
    assert result.action == "open"
    assert result.file is not None
    assert result.file.operation is FileOperation.OPEN


@pytest.mark.parametrize(
    ("mask_arg", "action"),
    [({"int_arg": 2}, "write"), ({"int_arg": 4}, "read"), ({}, "read")],
)
def test_tg_file_permission(mask_arg: dict[str, int], action: str) -> None:
    args: list[dict[str, Any]] = [{"file_arg": {"path": "/etc/passwd"}}, mask_arg]
    result = tetragon.parse_record(tg_kprobe(CURL, BASH, "security_file_permission", args, 3))
    assert result is not None
    assert result.action == action
    one_arg = tetragon.parse_record(tg_kprobe(CURL, BASH, "security_file_permission", args[:1], 3))
    assert one_arg is not None
    assert one_arg.action == "read"


def test_tg_ignored_records() -> None:
    assert tetragon.parse_record({"process_loader": {}, "time": "2026-12-05T10:00:00Z"}) is None
    assert tetragon.parse_record(tg_kprobe(CURL, BASH, "tcp_close", [], 3)) is None


@pytest.mark.parametrize(
    ("function", "args", "message"),
    [
        ("tcp_connect", [], "needs a sock_arg"),
        ("security_file_open", [], "needs a file_arg"),
        ("tcp_connect", [{"int_arg": 1}], "sock_arg"),
        ("security_file_open", "nope", "expected a list of objects"),
    ],
)
def test_tg_malformed_kprobes(function: str, args: Any, message: str) -> None:
    record = tg_kprobe(CURL, BASH, function, [], 3)
    record["process_kprobe"]["args"] = args
    with pytest.raises(SourceFormatError, match=re.escape(message)):
        tetragon.parse_record(record)


def test_tg_missing_process() -> None:
    with pytest.raises(SourceFormatError, match=r"process_exec\.process"):
        tetragon.parse_record({"process_exec": {}, "time": "2026-12-05T10:00:00Z"})
