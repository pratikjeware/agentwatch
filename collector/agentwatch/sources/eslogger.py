r"""Parse Apple ``eslogger`` JSON Lines into observations (macOS 13 and later).

Run the sensor with the events AgentWatch uses and pipe it to the collector::

    sudo eslogger exec fork exit open write create rename unlink \\
        | agentwatch collect --source eslogger --out events.ndjson

``eslogger(1)`` states that its JSON "is modelled after ``es_message_t``" with
field names matching the C structures in the Endpoint Security headers, and
that it is not a stable API. The fields read here were checked against
``EndpointSecurity/ESMessage.h`` and ``ESMessageCore.h`` in the macOS 27.2 SDK
(see ``docs/decisions/0008-eslogger-field-mapping.md``):

==================  ===============================================
Common field        eslogger JSON path
==================  ===============================================
timestamp           ``time``
pid                 ``process.audit_token.pid``
ppid                ``process.ppid``
start time          ``process.start_time`` (message version >= 3)
executable          ``process.executable.path``
effective uid       ``process.audit_token.euid``
signing id/team id  ``process.signing_id`` / ``process.team_id``
==================  ===============================================

The event payload sits under ``event.<short name>``, for example
``event.exec.target`` and ``event.exec.args``. The parser dispatches on that
key rather than on the numeric ``event_type``, whose values are an
implementation detail of the C enum.
"""

from collections.abc import Callable
from dataclasses import replace
from datetime import datetime
from typing import Final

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
    string_list,
    timestamp,
)
from agentwatch.telemetry import FileTarget, Lifecycle, Observation, ProcessImage

FWRITE: Final = 0x0002
"""``fflag`` bit for an open with write access (``<sys/fcntl.h>``)."""


def parse_process(record: Record, path: str) -> ProcessImage:
    """Convert an ``es_process_t`` object into a :class:`ProcessImage`.

    Args:
        record: The process object.
        path: Its dotted path in the message, for error messages.

    Returns:
        The process image (no arguments: ``es_process_t`` carries none).

    Raises:
        SourceFormatError: If a required field is missing or malformed.
    """
    token = mapping(record, "audit_token", path)
    executable = mapping(record, "executable", path)
    return ProcessImage(
        pid=integer(token, "pid", f"{path}audit_token."),
        start_time=timestamp(record, "start_time", path),
        executable=string(executable, "path", f"{path}executable."),
        ppid=optional_integer(record, "ppid", path),
        uid=optional_integer(token, "euid", f"{path}audit_token."),
        signing_id=optional_string(record, "signing_id", path),
        team_id=optional_string(record, "team_id", path),
    )


def _file_path(record: Record, key: str, path: str) -> str:
    return string(mapping(record, key, path), "path", f"{path}{key}.")


def _destination(payload: Record, path: str) -> str:
    """Resolve the ``destination`` union of create and rename events."""
    destination = mapping(payload, "destination", path)
    where = f"{path}destination."
    existing = optional_mapping(destination, "existing_file", where)
    if existing is not None:
        return string(existing, "path", f"{where}existing_file.")
    new_path = mapping(destination, "new_path", where)
    directory = _file_path(new_path, "dir", f"{where}new_path.")
    filename = string(new_path, "filename", f"{where}new_path.")
    return f"{directory.rstrip('/')}/{filename}"


_LIFECYCLE: Final = {"exec": Lifecycle.EXEC, "fork": Lifecycle.FORK, "exit": Lifecycle.EXIT}


def _observation(
    when: datetime,
    process: ProcessImage,
    action: str,
    *,
    parent: ProcessImage | None = None,
    file: FileTarget | None = None,
) -> Observation:
    lifecycle = _LIFECYCLE.get(action, Lifecycle.NONE)
    category = EventCategory.FILE if file is not None else EventCategory.PROCESS
    return Observation(
        timestamp=when,
        source=EventSource.ESLOGGER,
        host_os=HostOS.MACOS,
        category=category,
        action=action,
        process=process,
        lifecycle=lifecycle,
        parent=parent,
        file=file,
    )


def _exec(when: datetime, _process: ProcessImage, payload: Record) -> Observation:
    target = parse_process(mapping(payload, "target", "event.exec."), "event.exec.target.")
    args = string_list(payload, "args", "event.exec.")
    return _observation(when, replace(target, args=args), "exec")


def _fork(when: datetime, process: ProcessImage, payload: Record) -> Observation:
    child = parse_process(mapping(payload, "child", "event.fork."), "event.fork.child.")
    return _observation(when, child, "fork", parent=process)


def _exit(when: datetime, process: ProcessImage, _payload: Record) -> Observation:
    return _observation(when, process, "exit")


def _open(when: datetime, process: ProcessImage, payload: Record) -> Observation:
    flags = integer(payload, "fflag", "event.open.")
    operation = FileOperation.WRITE if flags & FWRITE else FileOperation.READ
    target = FileTarget(_file_path(payload, "file", "event.open."), operation)
    return _observation(when, process, "open", file=target)


def _write(when: datetime, process: ProcessImage, payload: Record) -> Observation:
    target = FileTarget(_file_path(payload, "target", "event.write."), FileOperation.WRITE)
    return _observation(when, process, "write", file=target)


def _create(when: datetime, process: ProcessImage, payload: Record) -> Observation:
    target = FileTarget(_destination(payload, "event.create."), FileOperation.CREATE)
    return _observation(when, process, "create", file=target)


def _rename(when: datetime, process: ProcessImage, payload: Record) -> Observation:
    source = _file_path(payload, "source", "event.rename.")
    target = FileTarget(source, FileOperation.RENAME, _destination(payload, "event.rename."))
    return _observation(when, process, "rename", file=target)


def _unlink(when: datetime, process: ProcessImage, payload: Record) -> Observation:
    target = FileTarget(_file_path(payload, "target", "event.unlink."), FileOperation.DELETE)
    return _observation(when, process, "unlink", file=target)


_Handler = Callable[[datetime, ProcessImage, Record], Observation]

_HANDLERS: Final[dict[str, _Handler]] = {
    "exec": _exec,
    "fork": _fork,
    "exit": _exit,
    "open": _open,
    "write": _write,
    "create": _create,
    "rename": _rename,
    "unlink": _unlink,
}


def parse_record(record: Record) -> Observation | None:
    """Parse one decoded eslogger JSON line.

    Args:
        record: The decoded JSON object.

    Returns:
        An observation, or ``None`` for event types the collector ignores.

    Raises:
        SourceFormatError: If the record is malformed.

    Example:
        >>> parse_record({"event": {"close": {}}}) is None
        True
    """
    event = mapping(record, "event")
    if len(event) != 1:
        msg = f"event: expected exactly one event payload, got {sorted(event)}"
        raise SourceFormatError(msg)
    (name,) = event
    handler = _HANDLERS.get(name)
    if handler is None:
        return None
    process = parse_process(mapping(record, "process"), "process.")
    return handler(timestamp(record, "time"), process, mapping(event, name, "event."))
