"""Bounded file reading shared by every loader.

AGENTS.md A.6 requires all external input to be validated and bounded. Every
file AgentWatch parses goes through :func:`read_text_bounded` so that an
unexpectedly large (or malicious) file fails loudly instead of exhausting
memory, and YAML is always parsed with the safe loader.
"""

from pathlib import Path
from typing import Any

import yaml

DEFAULT_MAX_BYTES = 5 * 1024 * 1024
"""Upper bound for hand-written YAML inputs such as the backlog (5 MiB)."""


class FileInputError(Exception):
    """Raised when an input file is missing, too large, or not parseable."""


def read_text_bounded(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> str:
    """Read a UTF-8 text file, refusing files larger than ``max_bytes``.

    Args:
        path: File to read.
        max_bytes: Largest accepted size in bytes.

    Returns:
        The decoded file contents.

    Raises:
        FileInputError: If the file does not exist, exceeds ``max_bytes`` or is
            not valid UTF-8.

    Example:
        >>> read_text_bounded(Path("backlog/rules.yaml"))[:3]
        '---'
    """
    try:
        size = path.stat().st_size
    except FileNotFoundError as exc:
        msg = f"{path}: file not found"
        raise FileInputError(msg) from exc
    if size > max_bytes:
        msg = f"{path}: {size} bytes exceeds the {max_bytes}-byte limit"
        raise FileInputError(msg)
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError as exc:
        msg = f"{path}: not valid UTF-8 ({exc.reason})"
        raise FileInputError(msg) from exc


def load_yaml_mapping(path: Path, max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, Any]:
    """Parse a YAML file whose top level must be a mapping.

    Args:
        path: YAML file to parse.
        max_bytes: Largest accepted size in bytes.

    Returns:
        The parsed top-level mapping.

    Raises:
        FileInputError: If the file cannot be read, is not valid YAML, or its
            top level is not a mapping.
    """
    text = read_text_bounded(path, max_bytes)
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        msg = f"{path}: invalid YAML: {exc}"
        raise FileInputError(msg) from exc
    if not isinstance(data, dict):
        msg = f"{path}: top level must be a mapping, got {type(data).__name__}"
        raise FileInputError(msg)
    return data
