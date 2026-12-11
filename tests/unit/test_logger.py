"""Unit tests for timestamped logger initialization."""

import io
import logging
import re
from pathlib import Path

import pytest

from file_scanner.logger import setup_logger

_ISO8601_UTC_PREFIX_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\+00:00 \| ")


def test_setup_logger_console_and_iso8601_format() -> None:
    buffer = io.StringIO()
    logger = setup_logger(name="test.file_scanner.console", level="INFO", stream=buffer)

    logger.info("Scan started")
    output = buffer.getvalue().strip()

    assert _ISO8601_UTC_PREFIX_RE.match(output)
    assert "INFO" in output
    assert "Scan started" in output


def test_setup_logger_optional_log_file(tmp_path: Path) -> None:
    log_path = tmp_path / "nested" / "scanner.log"
    buffer = io.StringIO()
    logger = setup_logger(
        name="test.file_scanner.file",
        level=logging.DEBUG,
        log_file=log_path,
        stream=buffer,
    )

    logger.debug("Debug event recorded")
    for handler in list(logger.handlers):
        handler.flush()
        handler.close()
        logger.removeHandler(handler)

    assert log_path.exists()
    content = log_path.read_text(encoding="utf-8")
    assert _ISO8601_UTC_PREFIX_RE.match(content)
    assert "Debug event recorded" in content


def test_setup_logger_prevents_duplicate_handlers_on_reinit() -> None:
    buffer = io.StringIO()
    logger_name = "test.file_scanner.reinit"

    logger = setup_logger(name=logger_name, level=logging.INFO, stream=buffer)
    logger = setup_logger(name=logger_name, level=logging.INFO, stream=buffer)
    logger = setup_logger(name=logger_name, level=logging.INFO, stream=buffer)

    assert len(logger.handlers) == 1
    logger.warning("Single emission check")
    lines = [line for line in buffer.getvalue().splitlines() if line.strip()]
    assert len(lines) == 1


def test_setup_logger_rejects_invalid_level() -> None:
    with pytest.raises(ValueError, match="Invalid log level"):
        setup_logger(name="test.file_scanner.bad_level", level="NOT_A_LEVEL")
