"""Regression tests for security hardening audit findings."""

import io
from pathlib import Path
from unittest.mock import patch

import pytest

from file_scanner.cli import EXIT_ERROR, run_cli
from file_scanner.config import default_rules_path, load_rules
from file_scanner.exceptions import ConfigError, InvalidTargetError, ReportWriteError
from file_scanner.logger import setup_logger
from file_scanner.models import sanitize_text
from file_scanner.reporter import validate_output_path
from file_scanner.scanner import scan_directory


def test_sanitize_text_strips_ansi_escapes_and_crlf() -> None:
    malicious = "normal\x1b[31mRED\x1b[0m\r\nFAKE-LOG-LINE\t\x00"
    cleaned = sanitize_text(malicious)
    assert "\x1b" not in cleaned
    assert "\r" not in cleaned
    assert "\n" not in cleaned
    assert "\x00" not in cleaned
    assert cleaned.startswith("normal?[31mRED?[0m??FAKE-LOG-LINE??")


def test_logger_sanitizes_control_sequences_in_messages() -> None:
    buffer = io.StringIO()
    logger = setup_logger(name="test.file_scanner.hardening", stream=buffer)
    logger.warning("Untrusted name: %s", "evil\x1b[2J\r\nFAKE")
    output = buffer.getvalue()
    assert "\x1b" not in output
    assert output.count("\n") == 1


def test_null_byte_paths_raise_domain_errors_instead_of_value_error(tmp_path: Path) -> None:
    with pytest.raises(InvalidTargetError, match="null byte"):
        scan_directory("bad\x00path")

    with pytest.raises(ConfigError, match="null byte"):
        load_rules("bad\x00rules.json")

    with pytest.raises(ReportWriteError, match="null byte"):
        validate_output_path("bad\x00out.json", tmp_path)

    exit_code = run_cli(["--target", "bad\x00target"])
    assert exit_code == EXIT_ERROR


def test_cli_sanitizes_ansi_from_error_output(capsys: object) -> None:
    exit_code = run_cli(["--target", "nonexistent\x1b[31mdir"])
    assert exit_code == EXIT_ERROR
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert "\x1b" not in captured.err
    assert "Error:" in captured.err


def test_validate_output_path_rejects_symlink_destination(tmp_path: Path) -> None:
    target = tmp_path / "scan"
    target.mkdir()
    symlink_out = tmp_path / "report_link.json"

    with (
        patch.object(Path, "is_symlink", return_value=True),
        pytest.raises(ReportWriteError, match="symbolic link"),
    ):
        validate_output_path(symlink_out, target)


def test_packaged_default_rules_matches_repo_config() -> None:
    repo_rules = Path(__file__).resolve().parents[2] / "config" / "default_rules.json"
    packaged_rules = (
        Path(__file__).resolve().parents[2] / "src" / "file_scanner" / "default_rules.json"
    )
    assert repo_rules.read_text(encoding="utf-8") == packaged_rules.read_text(encoding="utf-8")
    assert default_rules_path() == repo_rules
