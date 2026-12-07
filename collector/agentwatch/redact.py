"""Secret redaction and size bounds for agent-native telemetry.

Tool inputs, tool responses and prompts can contain credentials: an agent
that runs ``cat ~/.aws/credentials`` gets the keys back in ``tool_response``.
AgentWatch must not copy those secrets into its own logs (AGENTS.md A.6), so
the hook logger and mcp-tap pass every string through :func:`redact` before
writing it, then bound its length.

Redaction runs **before** truncation, so a secret that straddles the cut is
still recognised. Each match becomes ``[REDACTED:<kind>]``, which keeps the
fact that a secret was present (a detection signal in itself) without the
value.

The patterns are deliberately specific: they match the documented formats of
AWS access key ids, labelled AWS secret keys, GitHub tokens, Anthropic,
OpenAI and Slack tokens, and PEM private keys. A random 40-character string
with no label cannot be told apart from an AWS secret key and is not
redacted; docs/configuration.md lists this limit.
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

_START = r"(?:(?<![A-Za-z0-9])|(?<=\\[nrt]))"
"""A token starts after a non-alphanumeric character, or right after a JSON
escape such as ``\\n``: tool responses are logged as JSON text, where a token
at the start of a line follows the letter ``n`` of ``\\n``."""

PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        # A PEM block up to its END line, or to the end of a truncated input.
        re.compile(
            r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"
            r"(?:[^-]|-(?!----END ))*"
            r"(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----|$)"
        ),
    ),
    ("aws_access_key_id", re.compile(_START + r"(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])")),
    (
        "aws_secret_access_key",
        re.compile(
            r"(?i)(?<=aws_secret_access_key)(\s*[=:]\s*[\"']?)[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])"
        ),
    ),
    (
        "github_token",
        re.compile(_START + r"(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_\w{22,255})"),
    ),
    ("anthropic_api_key", re.compile(_START + r"sk-ant-[\w-]{20,}")),
    ("openai_api_key", re.compile(_START + r"sk-(?:proj-|svcacct-|admin-)?[\w-]{20,}")),
    ("slack_token", re.compile(_START + r"xox[abposr]-[\w-]{10,}")),
)
"""(kind, pattern) pairs, tried in order; earlier kinds win on overlapping text."""

DEFAULT_MAX_CHARS = 4096
"""Default bound on one string value written to an event."""

MAX_DEPTH = 8
"""Deepest nesting of dicts and lists kept in a sanitised value."""

MAX_ITEMS = 128
"""Most entries kept from one dict or list."""


@dataclass
class RedactionStats:
    """What :func:`redact` and :func:`sanitize` changed, for diagnostics.

    Attributes:
        redacted: Number of secrets replaced, by kind.
        truncated: Number of strings cut to the length bound.
    """

    redacted: dict[str, int] = field(default_factory=dict)
    truncated: int = 0


def _replace(kind: str, stats: RedactionStats | None) -> Any:
    def substitute(match: re.Match[str]) -> str:
        if stats is not None:
            stats.redacted[kind] = stats.redacted.get(kind, 0) + 1
        # Keep a captured separator (the "= " of a labelled secret).
        prefix = match.group(1) if match.re.groups else ""
        return f"{prefix}[REDACTED:{kind}]"

    return substitute


def redact(text: str, stats: RedactionStats | None = None) -> str:
    """Replace every recognised secret in ``text``.

    Args:
        text: Any string.
        stats: Updated with the number of secrets replaced, if given.

    Returns:
        The text with each secret replaced by ``[REDACTED:<kind>]``.

    Example:
        >>> redact("token ghp_" + "a" * 36)
        'token [REDACTED:github_token]'
    """
    for kind, pattern in PATTERNS:
        text = pattern.sub(_replace(kind, stats), text)
    return text


def truncate(text: str, max_chars: int, stats: RedactionStats | None = None) -> str:
    """Cut ``text`` to ``max_chars`` characters, saying how much was dropped.

    Args:
        text: Any string.
        max_chars: Longest result before the marker.
        stats: Updated with the truncation count, if given.

    Returns:
        ``text`` unchanged, or its start followed by ``…[truncated N chars]``.
    """
    if len(text) <= max_chars:
        return text
    if stats is not None:
        stats.truncated += 1
    return f"{text[:max_chars]}…[truncated {len(text) - max_chars} chars]"


def clean_text(
    text: str, max_chars: int = DEFAULT_MAX_CHARS, stats: RedactionStats | None = None
) -> str:
    """Redact, then truncate, one string.

    Args:
        text: Any string.
        max_chars: Length bound applied after redaction.
        stats: Updated with what changed, if given.

    Returns:
        The cleaned string.
    """
    return truncate(redact(text, stats), max_chars, stats)


def sanitize(
    value: Any,
    max_chars: int = DEFAULT_MAX_CHARS,
    stats: RedactionStats | None = None,
    _depth: int = 0,
) -> Any:
    """Redact and bound every string in a JSON value.

    Dicts and lists keep at most :data:`MAX_ITEMS` entries and nest at most
    :data:`MAX_DEPTH` levels; deeper values become the string
    ``"[truncated: nested too deep]"``. Numbers, booleans and ``None`` are
    returned unchanged.

    Args:
        value: A value decoded from JSON.
        max_chars: Length bound for each string.
        stats: Updated with what changed, if given.

    Returns:
        A new value safe to log.
    """
    if isinstance(value, str):
        return clean_text(value, max_chars, stats)
    if isinstance(value, Mapping | list) and _depth >= MAX_DEPTH:
        return "[truncated: nested too deep]"
    if isinstance(value, Mapping):
        items = list(value.items())
        if len(items) > MAX_ITEMS and stats is not None:
            stats.truncated += 1
        return {
            str(key): sanitize(item, max_chars, stats, _depth + 1)
            for key, item in items[:MAX_ITEMS]
        }
    if isinstance(value, list):
        if len(value) > MAX_ITEMS and stats is not None:
            stats.truncated += 1
        return [sanitize(item, max_chars, stats, _depth + 1) for item in value[:MAX_ITEMS]]
    return value
