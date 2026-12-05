"""Text and JSON diagnostic logging."""

import io
import json
import logging
import sys

from agentwatch.logconfig import JsonFormatter, LogFormat, configure_logging


def test_json_format_includes_extra_fields() -> None:
    stream = io.StringIO()
    configure_logging(LogFormat.JSON, logging.INFO, stream)
    logging.getLogger("agentwatch.test").info("hello %s", "world", extra={"rules": 3})
    record = json.loads(stream.getvalue())
    assert record["message"] == "hello world"
    assert record["level"] == "INFO"
    assert record["logger"] == "agentwatch.test"
    assert record["rules"] == 3


def test_text_format_and_level_filter() -> None:
    stream = io.StringIO()
    configure_logging(LogFormat.TEXT, logging.WARNING, stream)
    log = logging.getLogger("agentwatch.test")
    log.info("hidden")
    log.warning("shown")
    assert stream.getvalue() == "WARNING agentwatch.test: shown\n"


def test_reconfiguring_replaces_handlers() -> None:
    first, second = io.StringIO(), io.StringIO()
    configure_logging(LogFormat.TEXT, logging.INFO, first)
    configure_logging(LogFormat.TEXT, logging.INFO, second)
    logging.getLogger("agentwatch").info("once")
    assert first.getvalue() == ""
    assert second.getvalue().count("once") == 1


def _raise_boom() -> None:
    raise ValueError("boom")


def test_json_formatter_includes_exception() -> None:
    formatter = JsonFormatter()
    try:
        _raise_boom()
    except ValueError:
        record = logging.getLogger("x").makeRecord(
            "x", logging.ERROR, __file__, 1, "failed", (), exc_info=sys.exc_info()
        )
    payload = json.loads(formatter.format(record))
    assert "ValueError: boom" in payload["exception"]
