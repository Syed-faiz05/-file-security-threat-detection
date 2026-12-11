"""Timestamped console and optional file logging utilities."""

from __future__ import annotations

import logging
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import TextIO

from file_scanner.models import sanitize_text


class ISO8601UTCFormatter(logging.Formatter):
    """Log formatter emitting UTC timestamps in ISO-8601 format."""

    def formatTime(self, record: logging.LogRecord, datefmt: str | None = None) -> str:
        """Format the record creation time as an ISO-8601 UTC string."""
        dt = datetime.fromtimestamp(record.created, tz=UTC)
        if datefmt:
            return dt.strftime(datefmt)
        return dt.isoformat(timespec="seconds")

    def format(self, record: logging.LogRecord) -> str:
        """Format a log record while stripping unsafe control/escape characters."""
        formatted = super().format(record)
        return sanitize_text(formatted)


def _parse_log_level(level: int | str) -> int:
    if isinstance(level, bool):
        raise ValueError("Log level cannot be a boolean.")
    if isinstance(level, int):
        return level
    if isinstance(level, str):
        normalized = level.strip().upper()
        mapping = logging.getLevelNamesMapping()
        if normalized in mapping:
            return mapping[normalized]
    raise ValueError(f"Invalid log level: {level!r}")


def setup_logger(
    name: str = "file_scanner",
    level: int | str = logging.INFO,
    log_file: Path | str | None = None,
    stream: TextIO | None = None,
) -> logging.Logger:
    """Configure and return a logger with ISO-8601 UTC timestamps.

    Existing handlers on the target logger are closed and cleared before attaching
    new handlers so repeated initialization never produces duplicate log entries.

    Args:
        name: Logger name.
        level: Logging level (e.g., ``logging.INFO`` or ``"DEBUG"``).
        log_file: Optional path to a log file. Parent directories are created if needed.
        stream: Optional text stream for console output (defaults to ``sys.stderr``).

    Returns:
        Configured ``logging.Logger`` instance.
    """
    parsed_level = _parse_log_level(level)
    logger = logging.getLogger(name)
    logger.setLevel(parsed_level)
    logger.propagate = False

    for existing_handler in list(logger.handlers):
        logger.removeHandler(existing_handler)
        existing_handler.close()

    formatter = ISO8601UTCFormatter(fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s")

    console_handler = logging.StreamHandler(stream if stream is not None else sys.stderr)
    console_handler.setLevel(parsed_level)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    if log_file is not None:
        raw_log = str(log_file)
        if "\x00" in raw_log:
            raise ValueError("log_file path contains an unsafe null byte.")
        log_path = Path(log_file)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        file_handler = logging.FileHandler(log_path, encoding="utf-8")
        file_handler.setLevel(parsed_level)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger
