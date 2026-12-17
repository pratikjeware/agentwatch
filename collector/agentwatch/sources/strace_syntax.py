"""Read the text strace prints for one system call.

strace writes each call as ``name(arg, arg, ...) = result``. The arguments
are C-like: quoted strings with C escapes, ``[...]`` arrays, ``{...}``
structures, flag sets joined by ``|`` and file descriptors annotated with
``-y``/``-yy`` as ``3</path>`` or ``5<TCP:[1234]>``. This module splits that
text into pieces and decodes strings; :mod:`agentwatch.sources.strace` gives
the pieces meaning. Checked against strace 6.8 output (Ubuntu 24.04).

The text comes from processes under observation, so it is untrusted: every
function here is total over arbitrary input and raises
:class:`~agentwatch.sources.fields.SourceFormatError` instead of failing in
another way.
"""

import re
from dataclasses import dataclass
from typing import Final

from agentwatch.sources.fields import SourceFormatError

_CALL: Final = re.compile(
    r"^(?P<name>[a-z_0-9]+)\((?P<args>.*)\)\s+= "
    r"(?P<ret>-?\d+|0x[0-9a-f]+|\?)(?:<(?P<annotation>.*)>)?(?P<tail>(?: .*)?)$",
    re.DOTALL,
)
"""``name(args) = ret[<annotation>][ ERRNO (text)]``. ``args`` is greedy, so a
string argument that itself contains ``) = `` does not end the arguments early."""

_FD: Final = re.compile(r"^(?:-?\d+|AT_FDCWD)<(?P<annotation>.*)>$", re.DOTALL)
_OPENERS: Final = {"[": "]", "{": "}", "(": ")"}
_SIMPLE_ESCAPES: Final = {
    "n": b"\n",
    "t": b"\t",
    "r": b"\r",
    "v": b"\v",
    "f": b"\f",
    "a": b"\a",
    "b": b"\b",
    '"': b'"',
    "\\": b"\\",
    "'": b"'",
    "?": b"?",
}
_OCTAL_DIGITS: Final = 3
_HEX_DIGITS: Final = 2
_QUOTES: Final = 2


@dataclass(frozen=True, slots=True)
class Call:
    """One completed system call.

    Attributes:
        name: System call name, e.g. ``openat``.
        args: The top-level arguments, unparsed.
        result: The return value: an integer, or ``None`` for ``?``.
        annotation: The ``-y`` annotation of a returned file descriptor
            (``3</home/lab/.aws/credentials>`` gives the path), if any.
        error: The errno name of a failed call, e.g. ``ENOENT``.
    """

    name: str
    args: tuple[str, ...]
    result: int | None
    annotation: str | None
    error: str | None

    @property
    def failed(self) -> bool:
        """Whether the call returned an error (other than ``EINPROGRESS``)."""
        return self.error is not None and self.error != "EINPROGRESS"


def parse_call(text: str) -> Call | None:
    """Parse ``name(args) = result`` into a :class:`Call`.

    Args:
        text: The call text after the pid and timestamp.

    Returns:
        The call, or ``None`` if ``text`` is not a completed call (a signal,
        an exit notice or an interrupted call).

    Raises:
        SourceFormatError: If the arguments are unbalanced.

    Example:
        >>> parse_call('unlink("/tmp/x") = 0').args
        ('"/tmp/x"',)
    """
    match = _CALL.match(text)
    if match is None:
        return None
    ret = match["ret"]
    result = None if ret == "?" else int(ret, 0)
    tail = match["tail"].strip()
    error = tail.split(" ", 1)[0] if tail.startswith("E") else None
    return Call(
        name=match["name"],
        args=split_args(match["args"]),
        result=result,
        annotation=match["annotation"],
        error=error,
    )


def _skip_string(text: str, start: int) -> int:
    """Return the index just past the string literal that starts at ``start``."""
    index = start + 1
    while index < len(text):
        char = text[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            return index + 1
        index += 1
    msg = "strace: unterminated string"
    raise SourceFormatError(msg)


def split_args(text: str) -> tuple[str, ...]:
    """Split an argument list on its top-level commas.

    Args:
        text: Text between the call's parentheses (or a ``[...]``/``{...}``
            body).

    Returns:
        Each argument, stripped; empty for an empty list.

    Raises:
        SourceFormatError: If brackets or quotes do not balance.

    Example:
        >>> split_args('"a,b", [1, 2], {x=1, y=2}')
        ('"a,b"', '[1, 2]', '{x=1, y=2}')
    """
    parts: list[str] = []
    closers: list[str] = []
    begin = index = 0
    while index < len(text):
        char = text[index]
        if char == '"':
            index = _skip_string(text, index)
            continue
        if char in _OPENERS:
            closers.append(_OPENERS[char])
        elif closers and char == closers[-1]:
            closers.pop()
        elif char == "," and not closers:
            parts.append(text[begin:index].strip())
            begin = index + 1
        index += 1
    if closers:
        msg = f"strace: unbalanced arguments: {text[:80]!r}"
        raise SourceFormatError(msg)
    last = text[begin:].strip()
    if last or parts:
        parts.append(last)
    return tuple(parts)


def _escape(body: str, index: int) -> tuple[bytes, int]:
    """Decode the escape at ``body[index]`` (just after the backslash)."""
    char = body[index] if index < len(body) else ""
    if char in _SIMPLE_ESCAPES:
        return _SIMPLE_ESCAPES[char], index + 1
    if char == "x":
        digits = body[index + 1 : index + 1 + _HEX_DIGITS]
        if len(digits) == _HEX_DIGITS and all(d in "0123456789abcdefABCDEF" for d in digits):
            return bytes([int(digits, 16)]), index + 1 + _HEX_DIGITS
    end = index
    while end < len(body) and end - index < _OCTAL_DIGITS and body[end] in "01234567":
        end += 1
    if end > index:
        return bytes([int(body[index:end], 8) & 0xFF]), end
    msg = f"strace: bad escape \\{char!r}"
    raise SourceFormatError(msg)


def decode_string(token: str) -> str:
    r"""Decode one quoted strace string, e.g. ``"caf\303\251"`` to ``café``.

    A string strace cut at its ``-s`` limit ends in ``"...``; the decoded
    value keeps what was printed. Bytes that are not UTF-8 become U+FFFD.

    Args:
        token: The argument text, including the quotes.

    Returns:
        The decoded string.

    Raises:
        SourceFormatError: If ``token`` is not a string literal.

    Example:
        >>> decode_string('"a\\nb"')
        'a\nb'
    """
    text = token.removesuffix("...")
    if len(text) < _QUOTES or not text.startswith('"') or not text.endswith('"'):
        msg = f"strace: expected a string, got {token[:80]!r}"
        raise SourceFormatError(msg)
    body = text[1:-1]
    out = bytearray()
    index = 0
    while index < len(body):
        char = body[index]
        if char == "\\":
            decoded, index = _escape(body, index + 1)
            out += decoded
            continue
        out += char.encode("utf-8")
        index += 1
    return out.decode("utf-8", errors="replace")


def decode_string_array(token: str) -> tuple[str, ...]:
    """Decode an array of strings such as execve's ``argv``.

    strace ends an array it shortened with ``...``; that marker is dropped.

    Args:
        token: The argument text, including the brackets.

    Returns:
        The decoded strings.

    Raises:
        SourceFormatError: If ``token`` is not an array of strings.

    Example:
        >>> decode_string_array('["cat", "/etc/hosts"]')
        ('cat', '/etc/hosts')
    """
    if not token.startswith("[") or not token.endswith("]"):
        msg = f"strace: expected an array, got {token[:80]!r}"
        raise SourceFormatError(msg)
    return tuple(decode_string(item) for item in split_args(token[1:-1]) if item != "...")


def fd_annotation(token: str) -> str | None:
    """Return the ``-y`` annotation of a file descriptor argument.

    Args:
        token: E.g. ``AT_FDCWD</home/lab>`` or ``5<TCP:[1698]>``.

    Returns:
        The text between the angle brackets, or ``None`` if there is none.

    Example:
        >>> fd_annotation("AT_FDCWD</home/lab>")
        '/home/lab'
    """
    match = _FD.match(token)
    return match["annotation"] if match else None


def struct_fields(token: str) -> dict[str, str]:
    """Split a ``{key=value, ...}`` structure into its fields.

    Items without ``=`` (such as ``inet_pton(AF_INET6, "::1", &sin6_addr)``)
    are kept under their own text as the key, with an empty value.

    Args:
        token: The structure text, including the braces.

    Returns:
        Field names to raw values.

    Raises:
        SourceFormatError: If ``token`` is not a structure.

    Example:
        >>> struct_fields("{sa_family=AF_INET, sin_port=htons(80)}")["sin_port"]
        'htons(80)'
    """
    if not token.startswith("{") or not token.endswith("}"):
        msg = f"strace: expected a structure, got {token[:80]!r}"
        raise SourceFormatError(msg)
    fields: dict[str, str] = {}
    for item in split_args(token[1:-1]):
        key, sep, value = item.partition("=")
        fields[key.strip() if sep else item] = value.strip() if sep else ""
    return fields
