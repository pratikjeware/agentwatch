"""Typed accessors for decoded JSON records.

Sensor output is untrusted input (AGENTS.md A.6): a field can be missing or
have the wrong type. These helpers check each value and raise
:class:`SourceFormatError` naming the field path, so a malformed record is
reported precisely instead of failing with a ``KeyError`` or ``TypeError``
deep inside a parser.
"""

from collections.abc import Mapping
from datetime import datetime
from typing import Any

Record = Mapping[str, Any]


class SourceFormatError(Exception):
    """Raised when a sensor record lacks a required field or has a wrong type."""


def mapping(record: Record, key: str, path: str = "") -> Record:
    """Return ``record[key]`` as a mapping.

    Args:
        record: The enclosing object.
        key: Field name.
        path: Dotted path of ``record``, for error messages.

    Returns:
        The nested mapping.

    Raises:
        SourceFormatError: If the field is missing or not an object.
    """
    value = record.get(key)
    if not isinstance(value, Mapping):
        msg = f"{path}{key}: expected an object, got {type(value).__name__}"
        raise SourceFormatError(msg)
    return value


def optional_mapping(record: Record, key: str, path: str = "") -> Record | None:
    """Like :func:`mapping`, but a missing or ``null`` field gives ``None``."""
    if record.get(key) is None:
        return None
    return mapping(record, key, path)


def string(record: Record, key: str, path: str = "") -> str:
    """Return ``record[key]`` as a non-empty string.

    Raises:
        SourceFormatError: If the field is missing, empty or not a string.
    """
    value = record.get(key)
    if not isinstance(value, str) or not value:
        msg = f"{path}{key}: expected a non-empty string, got {value!r:.80}"
        raise SourceFormatError(msg)
    return value


def optional_string(record: Record, key: str, path: str = "") -> str | None:
    """Return ``record[key]`` as a string; missing, ``null`` or ``""`` give ``None``.

    Raises:
        SourceFormatError: If the field is present but not a string.
    """
    value = record.get(key)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        msg = f"{path}{key}: expected a string, got {type(value).__name__}"
        raise SourceFormatError(msg)
    return value


def integer(record: Record, key: str, path: str = "") -> int:
    """Return ``record[key]`` as a non-negative integer (booleans rejected).

    Raises:
        SourceFormatError: If the field is missing, negative or not an integer.
    """
    value = record.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        msg = f"{path}{key}: expected a non-negative integer, got {value!r:.80}"
        raise SourceFormatError(msg)
    return value


def optional_integer(record: Record, key: str, path: str = "") -> int | None:
    """Like :func:`integer`, but a missing or ``null`` field gives ``None``."""
    if record.get(key) is None:
        return None
    return integer(record, key, path)


def timestamp(record: Record, key: str, path: str = "") -> datetime:
    """Parse ``record[key]`` as an RFC 3339 timestamp with a timezone.

    Fractional seconds beyond microseconds (Tetragon reports nanoseconds) are
    truncated by :meth:`datetime.fromisoformat`.

    Raises:
        SourceFormatError: If the field is missing, unparseable or naive.
    """
    text = string(record, key, path)
    try:
        moment = datetime.fromisoformat(text)
    except ValueError as exc:
        msg = f"{path}{key}: not an RFC 3339 timestamp: {text!r:.80}"
        raise SourceFormatError(msg) from exc
    if moment.tzinfo is None:
        msg = f"{path}{key}: timestamp has no timezone: {text!r:.80}"
        raise SourceFormatError(msg)
    return moment


def string_list(record: Record, key: str, path: str = "") -> tuple[str, ...] | None:
    """Return ``record[key]`` as a tuple of strings; missing or ``null`` give ``None``.

    Raises:
        SourceFormatError: If the field is present but not a list of strings.
    """
    value = record.get(key)
    if value is None:
        return None
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        msg = f"{path}{key}: expected a list of strings"
        raise SourceFormatError(msg)
    return tuple(value)
