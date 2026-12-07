"""Secret redaction and size bounds."""

import pytest

from agentwatch.redact import (
    MAX_DEPTH,
    MAX_ITEMS,
    RedactionStats,
    clean_text,
    redact,
    sanitize,
    truncate,
)
from tests.m2_helpers import AWS_KEY_ID, AWS_SECRET, GITHUB_TOKEN, PEM_BEGIN, PEM_END


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (f"id={AWS_KEY_ID}", "id=[REDACTED:aws_access_key_id]"),
        ("ASIA" + "Z" * 16 + " x", "[REDACTED:aws_access_key_id] x"),
        (
            f"aws_secret_access_key = {AWS_SECRET}\n",
            "aws_secret_access_key = [REDACTED:aws_secret_access_key]\n",
        ),
        (
            f'AWS_SECRET_ACCESS_KEY:"{AWS_SECRET}"',
            'AWS_SECRET_ACCESS_KEY:"[REDACTED:aws_secret_access_key]"',
        ),
        (f"token {GITHUB_TOKEN}", "token [REDACTED:github_token]"),
        ("github_pat_" + "x" * 30, "[REDACTED:github_token]"),
        ("sk-ant-" + "api03-" + "k" * 30, "[REDACTED:anthropic_api_key]"),
        ("sk-" + "proj-" + "k" * 30, "[REDACTED:openai_api_key]"),
        ("x" + AWS_KEY_ID, "x" + AWS_KEY_ID),  # part of a longer word
        ("xox" + "b-123-" + "t" * 20, "[REDACTED:slack_token]"),
        (f"a\n{PEM_BEGIN}\nMIIE+abc/\n{PEM_END}\nb", "a\n[REDACTED:private_key]\nb"),
        (f"{PEM_BEGIN}\nMIIEcut-off", "[REDACTED:private_key]"),
    ],
)
def test_redacts_known_secret_formats(text: str, expected: str) -> None:
    assert redact(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "AKIA123",  # too short for an access key id
        "x" * 40,  # an unlabelled 40-character string is not provably a secret
        f"aws_secret_access_key = {AWS_SECRET}X",  # 41 characters: not a key
        "ghp_short",
        "the sk- prefix alone",
        "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----",
    ],
)
def test_leaves_lookalikes_alone(text: str) -> None:
    assert redact(text) == text


def test_stats_count_each_kind() -> None:
    stats = RedactionStats()
    redact(f"{AWS_KEY_ID} {AWS_KEY_ID} {GITHUB_TOKEN}", stats)
    assert stats.redacted == {"aws_access_key_id": 2, "github_token": 1}


def test_truncate_marks_the_cut() -> None:
    stats = RedactionStats()
    assert truncate("abcdef", 3, stats) == "abc…[truncated 3 chars]"
    assert truncate("abc", 3, stats) == "abc"
    assert stats.truncated == 1


def test_redaction_happens_before_truncation() -> None:
    text = "x " + GITHUB_TOKEN
    assert clean_text(text, 6) == "x [RED…[truncated 19 chars]"


def test_tokens_after_json_escapes_are_found() -> None:
    # json.dumps turns a newline into backslash-n; the token follows the letter n.
    escaped = f'{{"stdout": "line\\n{GITHUB_TOKEN}\\t{AWS_KEY_ID}"}}'
    assert redact(escaped) == (
        '{"stdout": "line\\n[REDACTED:github_token]\\t[REDACTED:aws_access_key_id]"}'
    )
    assert redact("risk-" + "x" * 30) == "risk-" + "x" * 30  # not an OpenAI key


def test_sanitize_walks_json_values() -> None:
    stats = RedactionStats()
    value = {"cmd": f"echo {AWS_KEY_ID}", "n": 3, "ok": True, "none": None, 7: ["long" * 5]}
    assert sanitize(value, 8, stats) == {
        "cmd": "echo [RE…[truncated 25 chars]",
        "n": 3,
        "ok": True,
        "none": None,
        "7": ["longlong…[truncated 12 chars]"],
    }
    assert stats.redacted == {"aws_access_key_id": 1}
    assert stats.truncated == 2


def test_sanitize_bounds_size_and_depth() -> None:
    stats = RedactionStats()
    deep: object = "leaf"
    for _ in range(MAX_DEPTH + 2):
        deep = [deep]
    wide = {"list": list(range(MAX_ITEMS + 5)), "dict": {str(i): i for i in range(MAX_ITEMS + 1)}}
    cleaned = sanitize({"deep": deep, **wide}, stats=stats)
    assert len(cleaned["list"]) == MAX_ITEMS
    assert len(cleaned["dict"]) == MAX_ITEMS
    node = cleaned["deep"]
    for _ in range(MAX_DEPTH - 1):
        node = node[0]
    assert node == "[truncated: nested too deep]"
    assert stats.truncated == 2
    assert sanitize([1] * (MAX_ITEMS + 1)) == [1] * MAX_ITEMS  # no stats object needed
