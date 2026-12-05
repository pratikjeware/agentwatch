"""Logging setup with an optional structured JSON format.

AGENTS.md A.3 forbids ``print`` for diagnostics. Commands log through the
standard :mod:`logging` module; :func:`configure_logging` chooses between a
human-readable format and one JSON object per line for log shippers.
"""

import json
import logging
from enum import StrEnum
from typing import TextIO

_RESERVED = frozenset(logging.makeLogRecord({}).__dict__) | {"message", "asctime"}


class LogFormat(StrEnum):
    """Supported diagnostic log formats."""

    TEXT = "text"
    JSON = "json"


class JsonFormatter(logging.Formatter):
    """Format each record as a single-line JSON object.

    Fields passed through ``extra=`` are included as top-level keys.
    """

    def format(self, record: logging.LogRecord) -> str:
        """Return ``record`` as compact JSON.

        Args:
            record: The log record.

        Returns:
            One line of JSON.
        """
        payload: dict[str, object] = {
            "time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        payload.update({k: v for k, v in record.__dict__.items() if k not in _RESERVED})
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str, sort_keys=True)


def configure_logging(log_format: LogFormat, level: int, stream: TextIO) -> None:
    """Configure the ``agentwatch`` logger hierarchy.

    Args:
        log_format: Text or JSON output.
        level: Minimum level to emit, e.g. ``logging.INFO``.
        stream: Where to write log lines (normally ``sys.stderr``).
    """
    handler = logging.StreamHandler(stream)
    if log_format is LogFormat.JSON:
        handler.setFormatter(JsonFormatter())
    else:
        handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logger = logging.getLogger("agentwatch")
    logger.handlers[:] = [handler]
    logger.setLevel(level)
    logger.propagate = False
