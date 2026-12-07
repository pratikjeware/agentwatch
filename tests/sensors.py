"""Builders for synthetic sensor records (eslogger and Tetragon).

The shapes follow ``es_message_t`` / ``es_process_t`` from the macOS SDK
headers and the ``tetragon.proto`` messages; see the source modules for the
field references. Tests build process trees from these instead of shipping
real captures, which would contain host-specific paths and environments.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

BASE = datetime(2026, 12, 5, 10, 0, 0, tzinfo=UTC)


def at(seconds: float) -> str:
    """RFC 3339 timestamp ``seconds`` after :data:`BASE`, with microseconds."""
    return (BASE + timedelta(seconds=seconds)).isoformat().replace("+00:00", "Z")


def es_process(
    pid: int,
    exe: str,
    *,
    ppid: int = 1,
    start: float = 0.0,
    uid: int = 501,
    signing_id: str | None = None,
    team_id: str | None = None,
) -> dict[str, Any]:
    """An ``es_process_t`` object as eslogger prints it."""
    return {
        "audit_token": {
            "pid": pid,
            "pidversion": 1,
            "euid": uid,
            "ruid": uid,
            "egid": 20,
            "rgid": 20,
            "auid": uid,
            "asid": 100,
        },
        "ppid": ppid,
        "original_ppid": ppid,
        "group_id": pid,
        "session_id": 100,
        "codesigning_flags": 0,
        "is_platform_binary": signing_id is not None and signing_id.startswith("com.apple."),
        "is_es_client": False,
        "signing_id": signing_id,
        "team_id": team_id,
        "executable": {"path": exe, "path_truncated": False},
        "start_time": at(start),
    }


def es_message(
    process: dict[str, Any], name: str, payload: dict[str, Any], t: float
) -> dict[str, Any]:
    """A whole eslogger JSON line (as a dict)."""
    return {
        "version": 8,
        "schema_version": 1,
        "time": at(t),
        "mach_time": 1,
        "seq_num": 1,
        "global_seq_num": 1,
        "action_type": 1,
        "event_type": 0,
        "process": process,
        "event": {name: payload},
    }


def es_fork(parent: dict[str, Any], child: dict[str, Any], t: float) -> dict[str, Any]:
    """A fork: ``parent`` forks ``child``."""
    return es_message(parent, "fork", {"child": child}, t)


def es_exec(
    before: dict[str, Any], target: dict[str, Any], args: list[str], t: float
) -> dict[str, Any]:
    """An exec: the process ``before`` becomes ``target`` with ``args``."""
    payload = {"target": target, "args": args, "cwd": {"path": "/tmp", "path_truncated": False}}
    return es_message(before, "exec", payload, t)


def es_spawn(
    parent: dict[str, Any], pid: int, exe: str, args: list[str], t: float
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Fork then exec: returns the child's process object and both records."""
    ppid = parent["audit_token"]["pid"]
    forked = es_process(pid, parent["executable"]["path"], ppid=ppid, start=t)
    target = es_process(pid, exe, ppid=ppid, start=t)
    return target, [es_fork(parent, forked, t), es_exec(forked, target, args, t + 0.001)]


def es_open(process: dict[str, Any], path: str, t: float, *, write: bool = False) -> dict[str, Any]:
    """An open of ``path`` (FREAD, or FREAD|FWRITE)."""
    payload = {"fflag": 3 if write else 1, "file": {"path": path, "path_truncated": False}}
    return es_message(process, "open", payload, t)


def tg_process(
    pid: int, binary: str, arguments: str = "", *, start: float = 0.0, uid: int = 1000
) -> dict[str, Any]:
    """A Tetragon ``Process`` object."""
    return {
        "exec_id": f"node1:{pid}:{start}",
        "pid": pid,
        "uid": uid,
        "cwd": "/home/dev",
        "binary": binary,
        "arguments": arguments,
        "flags": "execve clone",
        "start_time": at(start),
        "auid": uid,
        "parent_exec_id": "node1:1:0",
        "tid": pid,
    }


def tg_exec(process: dict[str, Any], parent: dict[str, Any] | None, t: float) -> dict[str, Any]:
    """A ``process_exec`` line."""
    body: dict[str, Any] = {"process": process}
    if parent is not None:
        body["parent"] = parent
    return {"process_exec": body, "node_name": "lab-vm", "time": at(t)}


def tg_kprobe(
    process: dict[str, Any],
    parent: dict[str, Any],
    function: str,
    args: list[dict[str, Any]],
    t: float,
) -> dict[str, Any]:
    """A ``process_kprobe`` line."""
    return {
        "process_kprobe": {
            "process": process,
            "parent": parent,
            "function_name": function,
            "args": args,
            "action": "KPROBE_ACTION_POST",
            "policy_name": "agentwatch",
        },
        "node_name": "lab-vm",
        "time": at(t),
    }
