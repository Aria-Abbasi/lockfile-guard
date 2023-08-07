"""Structured JSON logging for library and CLI diagnostics.

Human-facing scan output goes to stdout through rich; diagnostics always go to
stderr as one JSON object per line so CI log processors can parse them.
"""

from __future__ import annotations

import json
import logging
import sys
import time
from typing import Any, TextIO

LOGGER_NAME = "lockfile_guard"


class JsonFormatter(logging.Formatter):
    """Render log records as compact JSON with a stable key order."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": round(record.created, 3),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in ("event", "lockfile", "packages", "findings", "duration_ms"):
            value = getattr(record, key, None)
            if value is not None:
                payload[key] = value
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))


def configure_logging(level: str = "WARNING", stream: TextIO | None = None) -> logging.Logger:
    """Install the JSON handler exactly once and return the package logger."""

    logger = logging.getLogger(LOGGER_NAME)
    logger.setLevel(getattr(logging, level.upper(), logging.WARNING))
    logger.propagate = False
    for handler in list(logger.handlers):
        logger.removeHandler(handler)
    handler = logging.StreamHandler(stream or sys.stderr)
    handler.setFormatter(JsonFormatter())
    logger.addHandler(handler)
    logger.debug("logging configured", extra={"event": "logging.configured"})
    return logger


def get_logger(name: str | None = None) -> logging.Logger:
    """Return a child logger under the package namespace."""

    if name:
        return logging.getLogger(f"{LOGGER_NAME}.{name}")
    return logging.getLogger(LOGGER_NAME)


class Timer:
    """Small monotonic timer used to annotate scan duration."""

    def __init__(self) -> None:
        self._start = time.monotonic()

    @property
    def elapsed_ms(self) -> int:
        return int((time.monotonic() - self._start) * 1000)
