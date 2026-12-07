"""Parse Cilium Tetragon JSON export into observations (Linux).

Tetragon writes one JSON object per line (``/var/run/cilium/tetragon/tetragon.log``
or ``tetra getevents -o json``). Each line has ``time``, ``node_name`` and one
event key. Field names follow the ``tetragon.proto`` messages of the
``cilium/tetragon`` API (checked against v1.8.0; see
``docs/decisions/0009-linux-sensor-tetragon.md``):

* ``process_exec``: ``process`` and ``parent`` (``Process`` messages). Process
  execution is built into Tetragon; no TracingPolicy is needed for it.
* ``process_exit``: ``process``, ``parent``, ``status``, ``signal``.
* ``process_kprobe``: ``process``, ``parent``, ``function_name``, ``args``
  (``KprobeArgument``, one populated ``*_arg`` key each), ``policy_name``.
  AgentWatch's policies in ``lab/tetragon/`` hook ``tcp_connect`` (a
  ``sock_arg``), ``security_file_open`` (a ``file_arg``) and
  ``security_file_permission`` (a ``file_arg`` and the access mask as
  ``int_arg``).

``Process.arguments`` is a single string; it is split on whitespace to build
``process.args`` and kept verbatim in ``process.command_line``. Arguments that
contain spaces are therefore split; rules that need exact arguments should
match ``command_line``.
"""

from collections.abc import Sequence
from datetime import datetime
from typing import Any, Final

from agentwatch.schema import EventCategory, EventSource, FileOperation, HostOS
from agentwatch.sources.fields import (
    Record,
    SourceFormatError,
    integer,
    mapping,
    optional_integer,
    optional_mapping,
    optional_string,
    string,
    timestamp,
)
from agentwatch.telemetry import FileTarget, Lifecycle, NetworkTarget, Observation, ProcessImage

MAY_WRITE: Final = 0x2
"""Access-mask bit for write in ``security_file_permission`` (``<linux/fs.h>``)."""

MAY_READ: Final = 0x4
"""Access-mask bit for read in ``security_file_permission``."""

FILE_FUNCTIONS: Final = ("security_file_open", "security_file_permission")
NETWORK_FUNCTIONS: Final = ("tcp_connect",)


def parse_process(record: Record, path: str) -> ProcessImage:
    """Convert a Tetragon ``Process`` object into a :class:`ProcessImage`.

    Args:
        record: The process object.
        path: Its dotted path, for error messages.

    Returns:
        The process image with arguments split on whitespace.

    Raises:
        SourceFormatError: If a required field is missing or malformed.
    """
    binary = string(record, "binary", path)
    arguments = optional_string(record, "arguments", path)
    return ProcessImage(
        pid=integer(record, "pid", path),
        start_time=timestamp(record, "start_time", path),
        executable=binary,
        args=(binary, *(arguments.split() if arguments else ())),
        uid=optional_integer(record, "uid", path),
    )


def _with_ppid(process: ProcessImage, parent: ProcessImage | None) -> ProcessImage:
    if parent is None:
        return process
    return ProcessImage(
        pid=process.pid,
        start_time=process.start_time,
        executable=process.executable,
        ppid=parent.pid,
        args=process.args,
        uid=process.uid,
    )


def _arguments(payload: Record) -> Sequence[Record]:
    value = payload.get("args", [])
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        msg = "process_kprobe.args: expected a list of objects"
        raise SourceFormatError(msg)
    return value


def _file_target(function: str, args: Sequence[Record]) -> FileTarget:
    if not args:
        msg = f"process_kprobe.args: {function} needs a file_arg"
        raise SourceFormatError(msg)
    path = string(mapping(args[0], "file_arg", "process_kprobe.args[0]."), "path", "file_arg.")
    if function == "security_file_open":
        return FileTarget(path, FileOperation.OPEN)
    mask = optional_integer(args[1], "int_arg", "process_kprobe.args[1].") if len(args) > 1 else 0
    operation = FileOperation.WRITE if (mask or 0) & MAY_WRITE else FileOperation.READ
    return FileTarget(path, operation)


def _network_target(args: Sequence[Record]) -> NetworkTarget:
    if not args:
        msg = "process_kprobe.args: tcp_connect needs a sock_arg"
        raise SourceFormatError(msg)
    sock = mapping(args[0], "sock_arg", "process_kprobe.args[0].")
    return NetworkTarget(
        ip=optional_string(sock, "daddr", "sock_arg."),
        port=optional_integer(sock, "dport", "sock_arg."),
    )


def _kprobe_fields(payload: Record) -> dict[str, Any] | None:
    function = string(payload, "function_name", "process_kprobe.")
    args = _arguments(payload)
    if function in FILE_FUNCTIONS:
        target = _file_target(function, args)
        action = "open" if target.operation is FileOperation.OPEN else target.operation.value
        return {"category": EventCategory.FILE, "action": action, "file": target}
    if function in NETWORK_FUNCTIONS:
        target_net = _network_target(args)
        return {"category": EventCategory.NETWORK, "action": "connect", "network": target_net}
    return None


def _event_fields(name: str, payload: Record) -> dict[str, Any] | None:
    if name == "process_exec":
        return {"category": EventCategory.PROCESS, "action": "exec", "lifecycle": Lifecycle.EXEC}
    if name == "process_exit":
        return {"category": EventCategory.PROCESS, "action": "exit", "lifecycle": Lifecycle.EXIT}
    return _kprobe_fields(payload)


EVENT_KEYS: Final = ("process_exec", "process_exit", "process_kprobe")
"""Tetragon event keys this parser understands; other event types are ignored."""


def parse_record(record: Record) -> Observation | None:
    """Parse one decoded Tetragon JSON line.

    Args:
        record: The decoded JSON object.

    Returns:
        An observation, or ``None`` for event types and kprobe functions the
        collector ignores.

    Raises:
        SourceFormatError: If the record is malformed.

    Example:
        >>> parse_record({"process_loader": {}, "time": "2026-12-05T10:00:00Z"}) is None
        True
    """
    name = next((key for key in EVENT_KEYS if key in record), None)
    if name is None:
        return None
    payload = mapping(record, name)
    fields = _event_fields(name, payload)
    if fields is None:
        return None
    parent_record = optional_mapping(payload, "parent", f"{name}.")
    parent = None if parent_record is None else parse_process(parent_record, f"{name}.parent.")
    process = parse_process(mapping(payload, "process", f"{name}."), f"{name}.process.")
    when: datetime = timestamp(record, "time")
    return Observation(
        timestamp=when,
        source=EventSource.TETRAGON,
        host_os=HostOS.LINUX,
        process=_with_ppid(process, parent),
        parent=parent,
        host_name=optional_string(record, "node_name"),
        **fields,
    )
