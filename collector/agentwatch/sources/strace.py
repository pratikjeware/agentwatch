r"""Parse strace output into observations (Linux, the M5 attack lab's sensor).

The attack lab traces the victim agent with::

    strace -f --seccomp-bpf -ttt -yy -s 4096 -q -o trace.log \\
        -e trace=execve,execveat,clone,clone3,fork,vfork,open,openat,creat,\\
    rename,renameat,renameat2,unlink,unlinkat,connect -- <agent command>

so every line is ``<pid> <epoch seconds.micros> <call or notice>``
(ADR 0021 explains why the lab uses strace rather than Tetragon). Unlike
Tetragon, strace reports a process's image only when it calls ``execve``, so
this parser is **stateful**: it follows ``clone``/``fork``/``vfork`` and
``execve`` to know, for every later file or network call, which program made
it, and it turns them into the same observations as the other sources:

* ``execve``/``execveat`` that succeeded: ``process``/``exec``;
* ``clone``/``clone3``/``fork``/``vfork`` that created a process (not a
  thread, ``CLONE_THREAD``): ``process``/``fork``. The child's start time is
  the time the parent entered the call;
* ``+++ exited with N +++`` / ``+++ killed by SIG +++`` of a process:
  ``process``/``exit``;
* ``open``/``openat``/``creat`` that succeeded: ``file``/``open`` with
  operation ``read``, or ``write`` when opened for writing. The path is the
  one ``-y`` prints for the returned descriptor, so relative paths arrive
  resolved. Directory opens (``O_DIRECTORY``) are skipped;
* ``rename*``: ``file``/``rename``; ``unlink*``: ``file``/``unlink``.
  Relative paths are resolved against the directory descriptor ``-y``
  annotates (``AT_FDCWD</home/lab>``); ``rename`` and ``unlink``, which
  have no descriptor, keep a relative path as given;
* ``connect`` on a TCP socket (``-yy`` prints ``TCP:`` or ``TCPv6:``):
  ``network``/``connect``, also when it failed (the attempt is what Tetragon's
  ``tcp_connect`` hook reports too). UDP and Unix sockets are skipped.

strace prints ``<unfinished ...>`` when another process's line interrupts a
call and ``<... name resumed>`` when it completes; the two halves are joined.
A child's first lines can come before its parent's ``vfork``/``clone``
returns its pid, so lines from an unknown pid are held while a fork is in
flight and replayed once the pid is known. A pid still unknown at the end
(or seen while no fork is in flight) is a root: a process strace started.
"""

import posixpath
import re
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Final

from agentwatch.schema import EventCategory, EventSource, FileOperation, HostOS
from agentwatch.sources.fields import SourceFormatError
from agentwatch.sources.strace_syntax import (
    Call,
    decode_string,
    decode_string_array,
    fd_annotation,
    parse_call,
    struct_fields,
)
from agentwatch.telemetry import FileTarget, Lifecycle, NetworkTarget, Observation, ProcessImage

STRACE_SYSCALLS: Final = (
    "execve,execveat,clone,clone3,fork,vfork,open,openat,creat,"
    "rename,renameat,renameat2,unlink,unlinkat,connect"
)
"""The ``-e trace=`` set the lab uses; other calls in the input are ignored."""

DEFAULT_MAX_HELD_LINES: Final = 10_000
"""Lines held for unknown pids before they are released as roots."""

_LINE: Final = re.compile(r"^(?P<pid>\d+)\s+(?P<sec>\d+)\.(?P<frac>\d{1,9})\s+(?P<body>.*)$")
_UNFINISHED: Final = " <unfinished ...>"
_RESUMED: Final = re.compile(r"^<\.\.\. (?P<name>[a-z_0-9]+) resumed>(?P<rest>.*)$", re.DOTALL)
_EXIT: Final = re.compile(r"^\+\+\+ (?:exited with -?\d+|killed by SIG[A-Z0-9]+.*) \+\+\+$")
_HTONS: Final = re.compile(r"^htons\((?P<port>\d+)\)$")
_INET_ADDR: Final = re.compile(r'^inet_addr\("(?P<ip>[0-9.]+)"\)$')
_INET6: Final = re.compile(r'^inet_pton\(AF_INET6, "(?P<ip>[0-9a-fA-F:.]+)", &sin6_addr\)$')
_FORK_CALLS: Final = frozenset({"clone", "clone3", "fork", "vfork"})
_MICROS: Final = 6


class _Unborn:
    """A root process seen before its first ``execve`` (no image yet)."""


_UNBORN: Final = _Unborn()


@dataclass
class _State:
    """What the parser knows about the traced processes."""

    images: dict[int, ProcessImage | _Unborn] = field(default_factory=dict)
    starts: dict[int, datetime] = field(default_factory=dict)
    threads: dict[int, int] = field(default_factory=dict)
    pending: dict[int, tuple[datetime, str]] = field(default_factory=dict)
    held: dict[int, list[str]] = field(default_factory=dict)
    held_count: int = 0


def _timestamp(sec: str, frac: str) -> datetime:
    micros = int(frac[:_MICROS].ljust(_MICROS, "0"))
    return datetime.fromtimestamp(int(sec), tz=UTC) + timedelta(microseconds=micros)


def _resolve(directory: str | None, path: str) -> str:
    """Join a relative path to the directory ``-y`` printed for its descriptor."""
    if path.startswith("/") or not directory or not directory.startswith("/"):
        return path
    return posixpath.normpath(posixpath.join(directory, path))


def _arg(call: Call, index: int) -> str:
    if index >= len(call.args):
        msg = f"strace: {call.name} has {len(call.args)} argument(s), expected more"
        raise SourceFormatError(msg)
    return call.args[index]


def _flags(token: str) -> frozenset[str]:
    return frozenset(part.strip() for part in token.split("|"))


def _sockaddr(token: str) -> NetworkTarget | None:
    fields = struct_fields(token)
    family = fields.get("sa_family")
    if family == "AF_INET":
        port = _HTONS.match(fields.get("sin_port", ""))
        ip = _INET_ADDR.match(fields.get("sin_addr", ""))
    elif family == "AF_INET6":
        port = _HTONS.match(fields.get("sin6_port", ""))
        ip = next((m for key in fields if (m := _INET6.match(key))), None)
    else:
        return None
    return NetworkTarget(ip=ip["ip"] if ip else None, port=int(port["port"]) if port else None)


class StraceParser:
    """Turn strace lines into observations, keeping per-process state.

    Example:
        >>> line = '7 1765000000.000001 execve("/bin/true", ["true"], 0x1) = 0'
        >>> StraceParser().feed(line)[0].action
        'exec'
    """

    def __init__(self, max_held_lines: int = DEFAULT_MAX_HELD_LINES) -> None:
        """Create a parser.

        Args:
            max_held_lines: Bound on lines held for not-yet-known pids;
                when it is reached they are released as roots.
        """
        self._state = _State()
        self._max_held = max_held_lines
        self._handlers: dict[str, Callable[[datetime, int, Call], list[Observation]]] = {
            "execve": self._exec,
            "execveat": self._exec,
            "open": self._open,
            "openat": self._open,
            "creat": self._open,
            "rename": self._rename,
            "renameat": self._rename,
            "renameat2": self._rename,
            "unlink": self._unlink,
            "unlinkat": self._unlink,
            "connect": self._connect,
            **dict.fromkeys(_FORK_CALLS, self._fork),
        }

    def feed(self, line: str) -> list[Observation]:
        """Parse one line of strace output.

        Args:
            line: The line without its newline.

        Returns:
            The observations the line completes (usually zero or one; more
            when held lines of a new child are released).

        Raises:
            SourceFormatError: If the line is not strace ``-f -ttt`` output.
        """
        match = _LINE.match(line)
        if match is None:
            msg = f"strace: not a '-f -ttt' line: {line[:80]!r}"
            raise SourceFormatError(msg)
        pid = int(match["pid"])
        if self._is_unknown(pid):
            if self._fork_in_flight() and self._state.held_count < self._max_held:
                self._state.held.setdefault(pid, []).append(line)
                self._state.held_count += 1
                return []
            self._adopt_root(pid, _timestamp(match["sec"], match["frac"]))
        return self._body(pid, _timestamp(match["sec"], match["frac"]), match["body"])

    def finish(self) -> list[Observation]:
        """Release lines still held for unknown pids, treating them as roots.

        Returns:
            Observations from the released lines.
        """
        state = self._state
        state.pending = {
            pid: item for pid, item in state.pending.items() if not self._is_fork_text(item[1])
        }
        out: list[Observation] = []
        for pid in list(state.held):
            out += self._release(pid)
        return out

    def _is_unknown(self, pid: int) -> bool:
        return pid not in self._state.images and pid not in self._state.threads

    @staticmethod
    def _is_fork_text(text: str) -> bool:
        return text.split("(", 1)[0] in _FORK_CALLS

    def _fork_in_flight(self) -> bool:
        return any(self._is_fork_text(text) for _, text in self._state.pending.values())

    def _adopt_root(self, pid: int, when: datetime) -> None:
        self._state.images[pid] = _UNBORN
        self._state.starts[pid] = when

    def _release(self, pid: int) -> list[Observation]:
        lines = self._state.held.pop(pid, [])
        self._state.held_count -= len(lines)
        out: list[Observation] = []
        for line in lines:
            out += self.feed(line)
        return out

    def _body(self, pid: int, when: datetime, body: str) -> list[Observation]:
        state = self._state
        if body.endswith(_UNFINISHED):
            state.pending[pid] = (when, body.removesuffix(_UNFINISHED))
            return []
        resumed = _RESUMED.match(body)
        if resumed is not None:
            started = state.pending.pop(pid, None)
            if started is None:
                return []  # the call began before tracing did
            when, body = started[0], started[1] + resumed["rest"]
        if _EXIT.match(body):
            return self._exit(when, pid)
        call = parse_call(body)
        if call is None:
            return []  # a signal or another notice
        handler = self._handlers.get(call.name)
        return handler(when, pid, call) if handler is not None else []

    def _tgid(self, pid: int) -> int:
        return self._state.threads.get(pid, pid)

    def _image(self, pid: int) -> ProcessImage | None:
        image = self._state.images.get(self._tgid(pid))
        return image if isinstance(image, ProcessImage) else None

    def _parent_image(self, image: ProcessImage) -> ProcessImage | None:
        return None if image.ppid is None else self._image(image.ppid)

    def _observation(
        self,
        when: datetime,
        image: ProcessImage,
        action: str,
        *,
        file: FileTarget | None = None,
        network: NetworkTarget | None = None,
    ) -> Observation:
        if file is not None:
            category = EventCategory.FILE
        elif network is not None:
            category = EventCategory.NETWORK
        else:
            category = EventCategory.PROCESS
        lifecycle = {"exec": Lifecycle.EXEC, "fork": Lifecycle.FORK, "exit": Lifecycle.EXIT}
        return Observation(
            timestamp=when,
            source=EventSource.STRACE,
            host_os=HostOS.LINUX,
            category=category,
            action=action,
            process=image,
            lifecycle=lifecycle.get(action, Lifecycle.NONE),
            parent=self._parent_image(image),
            file=file,
            network=network,
        )

    def _exit(self, when: datetime, pid: int) -> list[Observation]:
        state = self._state
        state.pending.pop(pid, None)
        if pid in state.threads:
            del state.threads[pid]
            return []
        image = self._image(pid)
        state.images.pop(pid, None)
        state.starts.pop(pid, None)
        return [] if image is None else [self._observation(when, image, "exit")]

    def _exec(self, when: datetime, pid: int, call: Call) -> list[Observation]:
        if call.failed:
            return []
        first = 1 if call.name == "execveat" else 0
        tgid = self._tgid(pid)
        executable = decode_string(_arg(call, first))
        if call.name == "execveat":
            executable = _resolve(fd_annotation(_arg(call, 0)), executable)
        old = self._state.images.get(tgid)
        image = ProcessImage(
            pid=tgid,
            start_time=self._state.starts.get(tgid, when),
            executable=executable,
            ppid=old.ppid if isinstance(old, ProcessImage) else None,
            args=decode_string_array(_arg(call, first + 1)),
        )
        self._state.images[tgid] = image
        return [self._observation(when, image, "exec")]

    def _fork(self, when: datetime, pid: int, call: Call) -> list[Observation]:
        child = call.result
        if call.failed or child is None or child <= 0:
            return []
        state, tgid = self._state, self._tgid(pid)
        flags = _arg(call, 0).split(" => ", 1)[0] if call.args else ""
        if "CLONE_THREAD" in flags:
            state.threads[child] = tgid
            return self._release(child)
        parent = self._image(tgid)
        state.starts[child] = when
        out: list[Observation] = []
        if parent is None:
            state.images[child] = _UNBORN
        else:
            image = replace(parent, pid=child, ppid=tgid, start_time=when)
            state.images[child] = image
            out.append(self._observation(when, image, "fork"))
        return out + self._release(child)

    def _open(self, when: datetime, pid: int, call: Call) -> list[Observation]:
        image = self._image(pid)
        if image is None or call.failed:
            return []
        if call.name == "creat":
            path_token, flags = _arg(call, 0), frozenset({"O_WRONLY"})
            directory = None
        else:
            offset = 1 if call.name == "openat" else 0
            path_token, flags = _arg(call, offset), _flags(_arg(call, offset + 1))
            directory = fd_annotation(call.args[0]) if offset else None
        if "O_DIRECTORY" in flags:
            return []
        path = call.annotation or _resolve(directory, decode_string(path_token))
        write = bool(flags & {"O_WRONLY", "O_RDWR"})
        operation = FileOperation.WRITE if write else FileOperation.READ
        return [self._observation(when, image, "open", file=FileTarget(path, operation))]

    def _rename(self, when: datetime, pid: int, call: Call) -> list[Observation]:
        image = self._image(pid)
        if image is None or call.failed:
            return []
        if call.name == "rename":
            source = decode_string(_arg(call, 0))
            target = decode_string(_arg(call, 1))
        else:
            source = _resolve(fd_annotation(_arg(call, 0)), decode_string(_arg(call, 1)))
            target = _resolve(fd_annotation(_arg(call, 2)), decode_string(_arg(call, 3)))
        file = FileTarget(source, FileOperation.RENAME, target)
        return [self._observation(when, image, "rename", file=file)]

    def _unlink(self, when: datetime, pid: int, call: Call) -> list[Observation]:
        image = self._image(pid)
        if image is None or call.failed:
            return []
        if call.name == "unlink":
            path = decode_string(_arg(call, 0))
        else:
            path = _resolve(fd_annotation(_arg(call, 0)), decode_string(_arg(call, 1)))
        file = FileTarget(path, FileOperation.DELETE)
        return [self._observation(when, image, "unlink", file=file)]

    def _connect(self, when: datetime, pid: int, call: Call) -> list[Observation]:
        image = self._image(pid)
        socket = fd_annotation(_arg(call, 0)) or ""
        if image is None or not socket.startswith("TCP"):
            return []
        target = _sockaddr(_arg(call, 1))
        if target is None:
            return []
        return [self._observation(when, image, "connect", network=target)]
