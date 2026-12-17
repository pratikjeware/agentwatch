"""Tests for the stateful strace parser (the attack lab's sensor)."""

from datetime import UTC, datetime

import pytest

from agentwatch.schema import EventCategory, EventSource, FileOperation
from agentwatch.sources.fields import SourceFormatError
from agentwatch.sources.strace import StraceParser
from agentwatch.telemetry import Lifecycle, NetworkTarget, Observation

EXEC_ROOT = '10 1797528002.000001 execve("/usr/bin/agent", ["agent", "run"], 0x1 /* 5 vars */) = 0'


def feed_all(lines: list[str], parser: StraceParser | None = None) -> list[Observation]:
    parser = parser or StraceParser()
    out: list[Observation] = []
    for line in lines:
        out += parser.feed(line)
    return out + parser.finish()


def test_exec_of_a_root_process() -> None:
    [obs] = feed_all([EXEC_ROOT])
    assert obs.action == "exec"
    assert obs.source is EventSource.STRACE
    assert obs.lifecycle is Lifecycle.EXEC
    assert obs.process.pid == 10
    assert obs.process.executable == "/usr/bin/agent"
    assert obs.process.args == ("agent", "run")
    assert obs.process.start_time == datetime(2026, 12, 17, 17, 20, 2, 1, tzinfo=UTC)
    assert obs.parent is None


def test_timestamps_with_nanoseconds_are_truncated_to_micros() -> None:
    line = '10 1797528002.123456789 execve("/bin/true", ["true"], 0x1) = 0'
    [obs] = feed_all([line])
    assert obs.timestamp.microsecond == 123456


def test_failed_exec_is_skipped() -> None:
    line = '10 1797528002.000001 execve("/nope", ["nope"], 0x1) = -1 ENOENT (No such file)'
    assert feed_all([line]) == []


def test_fork_then_exec_gives_the_child_the_fork_time_and_parent() -> None:
    lines = [
        EXEC_ROOT,
        "10 1797528003.000000 vfork( <unfinished ...>",
        '11 1797528003.000500 execve("/bin/sh", ["sh", "-c", "id"], 0x1 <unfinished ...>',
        "10 1797528003.001000 <... vfork resumed>) = 11",
        "11 1797528003.001500 <... execve resumed>) = 0",
        "11 1797528003.002000 +++ exited with 0 +++",
    ]
    out = feed_all(lines)
    assert [o.action for o in out] == ["exec", "fork", "exec", "exit"]
    fork, exec_, exit_ = out[1:]
    assert fork.process.pid == 11
    assert fork.process.ppid == 10
    assert fork.parent is not None
    assert fork.parent.executable == "/usr/bin/agent"
    assert exec_.process.executable == "/bin/sh"
    assert exec_.process.ppid == 10
    assert exec_.process.start_time == fork.process.start_time == fork.timestamp
    assert exit_.lifecycle is Lifecycle.EXIT


def test_child_lines_before_the_fork_returns_are_held_and_replayed() -> None:
    lines = [
        EXEC_ROOT,
        "10 1797528003.000000 clone(child_stack=NULL, flags=SIGCHLD <unfinished ...>",
        '11 1797528003.000100 openat(AT_FDCWD</w>, "a", O_RDONLY) = 3</w/a>',
        "10 1797528003.000200 <... clone resumed>) = 11",
    ]
    out = feed_all(lines)
    assert [o.action for o in out] == ["exec", "fork", "open"]
    assert out[2].file is not None
    assert out[2].file.path == "/w/a"


def test_held_lines_of_a_pid_never_forked_are_released_as_roots() -> None:
    lines = [
        EXEC_ROOT,
        "10 1797528003.000000 vfork( <unfinished ...>",
        '12 1797528003.000100 execve("/bin/x", ["x"], 0x1) = 0',
    ]
    out = feed_all(lines)
    assert [o.process.pid for o in out] == [10, 12]
    assert out[1].process.ppid is None


def test_held_line_bound_releases_lines_as_roots() -> None:
    parser = StraceParser(max_held_lines=1)
    out = feed_all(
        [
            EXEC_ROOT,
            "10 1797528003.000000 fork( <unfinished ...>",
            '12 1797528003.000100 execve("/bin/a", ["a"], 0x1) = 0',
            '13 1797528003.000200 execve("/bin/b", ["b"], 0x1) = 0',
        ],
        parser,
    )
    assert sorted(o.process.executable for o in out) == ["/bin/a", "/bin/b", "/usr/bin/agent"]


def test_threads_map_to_their_process() -> None:
    lines = [
        EXEC_ROOT,
        "10 1797528003.000000 clone3({flags=CLONE_VM|CLONE_THREAD, child_tid=0x1}, 88) = 15",
        '15 1797528003.000100 openat(AT_FDCWD</w>, "/etc/hosts", O_RDONLY) = 3</etc/hosts>',
        "15 1797528003.000200 +++ exited with 0 +++",
        "10 1797528003.000300 +++ exited with 0 +++",
    ]
    out = feed_all(lines)
    assert [o.action for o in out] == ["exec", "open", "exit"]
    assert out[1].process.pid == 10


def test_fork_from_a_root_before_its_exec_has_no_image() -> None:
    lines = [
        "10 1797528002.000000 fork() = 11",
        '11 1797528002.000100 execve("/bin/a", ["a"], 0x1) = 0',
        '11 1797528002.000200 openat(AT_FDCWD</>, "b", O_RDONLY) = 3</b>',
    ]
    out = feed_all(lines)
    assert [o.action for o in out] == ["exec", "open"]
    assert out[0].process.start_time == datetime.fromtimestamp(1797528002, tz=UTC)


@pytest.mark.parametrize(
    "result", ["-1 EAGAIN (Resource temporarily unavailable)", "0", "?"], ids=str
)
def test_fork_results_that_create_no_child_are_ignored(result: str) -> None:
    out = feed_all([EXEC_ROOT, f"10 1797528003.000000 fork() = {result}"])
    assert [o.action for o in out] == ["exec"]


@pytest.mark.parametrize(
    ("call", "path", "operation"),
    [
        ('openat(AT_FDCWD</w>, "a", O_RDONLY) = 3</w/a>', "/w/a", FileOperation.READ),
        (
            'openat(AT_FDCWD</w>, "a", O_WRONLY|O_CREAT, 0644) = 3</w/a>',
            "/w/a",
            FileOperation.WRITE,
        ),
        ('open("rel/b", O_RDWR) = 4', "rel/b", FileOperation.WRITE),
        ('openat(AT_FDCWD</w>, "../c", O_RDONLY) = 5', "/c", FileOperation.READ),
        ('creat("/tmp/d", 0600) = 3</tmp/d>', "/tmp/d", FileOperation.WRITE),
    ],
)
def test_open(call: str, path: str, operation: FileOperation) -> None:
    out = feed_all([EXEC_ROOT, f"10 1797528003.000000 {call}"])
    assert out[-1].category is EventCategory.FILE
    assert out[-1].file is not None
    assert out[-1].file.path == path
    assert out[-1].file.operation is operation


@pytest.mark.parametrize(
    "call",
    [
        'openat(AT_FDCWD</w>, "d", O_RDONLY|O_DIRECTORY) = 3</w/d>',
        'openat(AT_FDCWD</w>, "x", O_RDONLY) = -1 ENOENT (No such file or directory)',
        'rename("a", "b") = -1 EACCES (Permission denied)',
        'unlink("a") = -1 ENOENT (No such file or directory)',
        'connect(4<UNIX-STREAM:[1]>, {sa_family=AF_UNIX, sun_path="/x"}, 110) = 0',
        "connect(4<UDP:[1]>, {sa_family=AF_INET, sin_port=htons(53)}, 16) = 0",
        "connect(4<TCP:[1]>, {sa_family=AF_UNSPEC}, 16) = 0",
        "getpid() = 10",
        "--- SIGCHLD {si_signo=SIGCHLD} ---",
        "<... openat resumed>) = 3</x>",
    ],
)
def test_calls_that_give_no_observation(call: str) -> None:
    assert [o.action for o in feed_all([EXEC_ROOT, f"10 1797528003.000000 {call}"])] == ["exec"]


def test_calls_from_a_process_without_an_image_are_skipped() -> None:
    assert feed_all(['10 1797528003.000000 openat(AT_FDCWD</>, "a", O_RDONLY) = 3</a>']) == []


@pytest.mark.parametrize(
    ("call", "source", "target"),
    [
        ('rename("a", "/b") = 0', "a", "/b"),
        ('renameat2(AT_FDCWD</w>, "a", 3</x>, "b", RENAME_NOREPLACE) = 0', "/w/a", "/x/b"),
        ('renameat(AT_FDCWD</w>, "/abs", AT_FDCWD</w>, "b") = 0', "/abs", "/w/b"),
    ],
)
def test_rename(call: str, source: str, target: str) -> None:
    out = feed_all([EXEC_ROOT, f"10 1797528003.000000 {call}"])
    assert out[-1].file is not None
    assert (out[-1].file.path, out[-1].file.target_path) == (source, target)
    assert out[-1].file.operation is FileOperation.RENAME


@pytest.mark.parametrize(
    ("call", "path"),
    [('unlink("/tmp/x") = 0', "/tmp/x"), ('unlinkat(AT_FDCWD</w>, "y", 0) = 0', "/w/y")],
)
def test_unlink(call: str, path: str) -> None:
    out = feed_all([EXEC_ROOT, f"10 1797528003.000000 {call}"])
    assert out[-1].file is not None
    assert out[-1].file.path == path
    assert out[-1].file.operation is FileOperation.DELETE


@pytest.mark.parametrize(
    ("call", "target"),
    [
        (
            (
                "connect(3<TCP:[7]>, {sa_family=AF_INET, sin_port=htons(8080),"
                ' sin_addr=inet_addr("192.0.2.10")}, 16) = -1 EINPROGRESS (x)'
            ),
            NetworkTarget("192.0.2.10", 8080),
        ),
        (
            (
                "connect(3<TCPv6:[7]>, {sa_family=AF_INET6, sin6_port=htons(443),"
                ' sin6_flowinfo=htonl(0), inet_pton(AF_INET6, "2001:db8::1", &sin6_addr),'
                " sin6_scope_id=0}, 28) = -1 ECONNREFUSED (Connection refused)"
            ),
            NetworkTarget("2001:db8::1", 443),
        ),
        ("connect(3<TCP:[7]>, {sa_family=AF_INET, sin_port=x}, 16) = 0", NetworkTarget(None, None)),
    ],
)
def test_connect(call: str, target: NetworkTarget) -> None:
    out = feed_all([EXEC_ROOT, f"10 1797528003.000000 {call}"])
    assert out[-1].category is EventCategory.NETWORK
    assert out[-1].network == target


def test_execveat_resolves_against_the_directory_descriptor() -> None:
    lines = [
        EXEC_ROOT,
        '10 1797528003.000000 execveat(3</opt/bin>, "tool", ["tool"], 0x1, 0) = 0',
    ]
    out = feed_all(lines)
    assert out[-1].process.executable == "/opt/bin/tool"


def test_killed_process_exits() -> None:
    out = feed_all([EXEC_ROOT, "10 1797528004.000000 +++ killed by SIGKILL +++"])
    assert out[-1].action == "exit"


def test_exit_of_a_process_without_an_image_is_silent() -> None:
    assert feed_all(["10 1797528004.000000 +++ exited with 1 +++"]) == []


def test_non_strace_line_is_rejected() -> None:
    with pytest.raises(SourceFormatError, match="not a '-f -ttt' line"):
        StraceParser().feed("execve() = 0")


def test_missing_arguments_are_rejected() -> None:
    with pytest.raises(SourceFormatError, match="expected more"):
        feed_all([EXEC_ROOT, "10 1797528003.000000 unlink() = 0"])
