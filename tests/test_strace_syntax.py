"""Tests for the strace call-text reader."""

import pytest

from agentwatch.sources.fields import SourceFormatError
from agentwatch.sources.strace_syntax import (
    Call,
    decode_string,
    decode_string_array,
    fd_annotation,
    parse_call,
    split_args,
    struct_fields,
)


def test_parse_call_reads_name_args_result_and_annotation() -> None:
    call = parse_call('openat(AT_FDCWD</home/lab>, "x", O_RDONLY) = 3</home/lab/x>')
    assert call == Call(
        name="openat",
        args=("AT_FDCWD</home/lab>", '"x"', "O_RDONLY"),
        result=3,
        annotation="/home/lab/x",
        error=None,
    )
    assert not call.failed


def test_parse_call_reads_errors() -> None:
    call = parse_call('openat(AT_FDCWD, "/nope", O_RDONLY) = -1 ENOENT (No such file or directory)')
    assert call is not None
    assert call.result == -1
    assert call.error == "ENOENT"
    assert call.failed


def test_einprogress_is_not_a_failure() -> None:
    call = parse_call("connect(3<TCP:[1]>, {sa_family=AF_INET}, 16) = -1 EINPROGRESS (x)")
    assert call is not None
    assert call.error == "EINPROGRESS"
    assert not call.failed


def test_parse_call_handles_unknown_and_hex_results() -> None:
    unknown = parse_call("exit_group(0) = ?")
    hexed = parse_call("mmap(NULL, 4096) = 0x7f00")
    assert unknown is not None
    assert unknown.result is None
    assert hexed is not None
    assert hexed.result == 0x7F00


def test_parse_call_keeps_parentheses_inside_strings() -> None:
    call = parse_call('unlink("a) = 0 b") = 0')
    assert call is not None
    assert call.args == ('"a) = 0 b"',)


@pytest.mark.parametrize(
    "text", ["--- SIGCHLD {si_signo=SIGCHLD} ---", "+++ exited with 0 +++", ""]
)
def test_parse_call_returns_none_for_notices(text: str) -> None:
    assert parse_call(text) is None


def test_parse_call_with_no_arguments() -> None:
    call = parse_call("fork() = 12")
    assert call is not None
    assert call.args == ()


def test_split_args_respects_nesting_and_strings() -> None:
    assert split_args('"a,\\"b", [1, 2], {x=1, y=(2, 3)}') == (
        '"a,\\"b"',
        "[1, 2]",
        "{x=1, y=(2, 3)}",
    )


def test_split_args_keeps_an_empty_last_argument_after_a_comma() -> None:
    assert split_args("a, ") == ("a", "")


@pytest.mark.parametrize("text", ["[1, 2", '"open', "{a=[1}"])
def test_split_args_rejects_unbalanced_text(text: str) -> None:
    with pytest.raises(SourceFormatError):
        split_args(text)


def test_decode_string_handles_escapes() -> None:
    assert decode_string(r'"a\nb\t\"q\"\\\x41\101\0"') == 'a\nb\t"q"\\AA\x00'


def test_decode_string_decodes_utf8_octal_bytes() -> None:
    assert decode_string(r'"caf\303\251"') == "café"


def test_decode_string_replaces_invalid_utf8() -> None:
    assert decode_string(r'"\377"') == "\ufffd"


def test_decode_string_keeps_a_truncated_string() -> None:
    assert decode_string('"abc"...') == "abc"


def test_decode_string_short_hex_falls_back_to_error() -> None:
    with pytest.raises(SourceFormatError, match="bad escape"):
        decode_string(r'"\xZ"')


@pytest.mark.parametrize("token", ["abc", '"', "NULL", r'"\q"', '"a\\'])
def test_decode_string_rejects_non_strings(token: str) -> None:
    with pytest.raises(SourceFormatError):
        decode_string(token)


def test_decode_string_array_drops_the_ellipsis() -> None:
    assert decode_string_array('["a", "b", ...]') == ("a", "b")
    assert decode_string_array("[]") == ()


def test_decode_string_array_rejects_non_arrays() -> None:
    with pytest.raises(SourceFormatError, match="expected an array"):
        decode_string_array("0x7ffd /* 5 vars */")


def test_fd_annotation() -> None:
    assert fd_annotation("AT_FDCWD</home/lab>") == "/home/lab"
    assert fd_annotation("5<TCP:[1698]>") == "TCP:[1698]"
    assert fd_annotation("5") is None


def test_struct_fields_keeps_items_without_equals() -> None:
    fields = struct_fields(
        '{sa_family=AF_INET6, sin6_port=htons(443), inet_pton(AF_INET6, "::1", &sin6_addr)}'
    )
    assert fields["sa_family"] == "AF_INET6"
    assert fields['inet_pton(AF_INET6, "::1", &sin6_addr)'] == ""


def test_struct_fields_rejects_non_structures() -> None:
    with pytest.raises(SourceFormatError, match="expected a structure"):
        struct_fields("0x1234")
