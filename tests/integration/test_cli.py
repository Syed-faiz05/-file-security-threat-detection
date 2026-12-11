"""Integration tests for the CLI workflow, reports, error handling, and exit codes."""

import json
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from file_scanner.cli import EXIT_CLEAN, EXIT_ERROR, EXIT_SUSPICIOUS, run_cli
from file_scanner.exceptions import FileReadError


def _snapshot_tree(root: Path) -> dict[str, tuple[bytes, int]]:
    snapshot: dict[str, tuple[bytes, int]] = {}
    for item in sorted(root.rglob("*")):
        if item.is_file():
            rel = item.relative_to(root).as_posix()
            snapshot[rel] = (item.read_bytes(), item.stat().st_mtime_ns)
    return snapshot


def test_cli_clean_scan_and_empty_directory(tmp_path: Path, capsys: object) -> None:
    empty_dir = tmp_path / "empty_target"
    empty_dir.mkdir()

    code_empty = run_cli(["--target", str(empty_dir)])
    assert code_empty == EXIT_CLEAN

    clean_dir = tmp_path / "clean_target"
    clean_dir.mkdir()
    (clean_dir / "notes.txt").write_text("Benign notes", encoding="utf-8")
    (clean_dir / ".gitignore").write_text("*.log\n", encoding="utf-8")
    json_out = tmp_path / "reports" / "clean.json"
    text_out = tmp_path / "reports" / "clean.txt"
    log_out = tmp_path / "logs" / "clean.log"

    before = _snapshot_tree(clean_dir)
    code_clean = run_cli(
        [
            "--target",
            str(clean_dir),
            "--output-json",
            str(json_out),
            "--output-text",
            str(text_out),
            "--log-file",
            str(log_out),
        ]
    )
    after = _snapshot_tree(clean_dir)

    assert code_clean == EXIT_CLEAN
    assert before == after
    assert json_out.exists()
    assert text_out.exists()
    assert log_out.exists()

    decoded = json.loads(json_out.read_text(encoding="utf-8"))
    assert decoded["summary"]["clean_files_count"] == 2
    assert decoded["summary"]["suspicious_files_count"] == 0
    assert decoded["summary"]["highest_severity"] is None


def test_cli_suspicious_and_combined_detector_findings(tmp_path: Path) -> None:
    target_dir = tmp_path / "scan_target"
    target_dir.mkdir()
    (target_dir / "safe.txt").write_text("All clear.", encoding="utf-8")
    (target_dir / "script.ps1").write_text("Write-Output 'ok'", encoding="utf-8")
    # Combined finding: deceptive double extension + harmless simulated marker
    (target_dir / "invoice.pdf.exe").write_text(
        "Wrapper with SIMULATED-THREAT-TEST-SIGNATURE-V1 indicator.",
        encoding="utf-8",
    )

    json_out = tmp_path / "out" / "findings.json"
    text_out = tmp_path / "out" / "findings.txt"

    before = _snapshot_tree(target_dir)
    exit_code = run_cli(
        [
            "--target",
            str(target_dir),
            "--output-json",
            str(json_out),
            "--output-text",
            str(text_out),
            "--verbose",
        ]
    )
    after = _snapshot_tree(target_dir)

    assert exit_code == EXIT_SUSPICIOUS
    assert before == after

    decoded = json.loads(json_out.read_text(encoding="utf-8"))
    assert decoded["summary"]["clean_files_count"] == 1
    assert decoded["summary"]["suspicious_files_count"] == 2
    assert decoded["summary"]["highest_severity"] == "CRITICAL"

    by_path = {entry["path"]: entry for entry in decoded["suspicious_files"]}
    assert by_path["script.ps1"]["severity"] == "MEDIUM"
    assert by_path["invoice.pdf.exe"]["severity"] == "CRITICAL"
    detectors_hit = {f["detector"] for f in by_path["invoice.pdf.exe"]["findings"]}
    assert detectors_hit == {"extension", "signature"}

    text_content = text_out.read_text(encoding="utf-8")
    assert "[CRITICAL] invoice.pdf.exe" in text_content
    assert "[MEDIUM] script.ps1" in text_content


def test_cli_custom_rules_file(tmp_path: Path) -> None:
    target_dir = tmp_path / "target"
    target_dir.mkdir()
    (target_dir / "custom.xyz").write_text("custom test file", encoding="utf-8")

    custom_rules = {
        "schema_version": "1.0",
        "max_file_scan_bytes": 1024,
        "suspicious_extensions": {"high_risk": [".xyz"], "medium_risk": []},
        "benign_document_extensions": [".txt"],
        "benign_compound_extensions": [".tar.gz"],
        "simulated_signatures": {"hashes": [], "patterns": []},
        "classification": {
            "double_extension_severity": "HIGH",
            "high_risk_extension_severity": "MEDIUM",
            "medium_risk_extension_severity": "LOW",
            "multi_finding_escalation": True,
        },
    }
    rules_path = tmp_path / "custom_rules.json"
    rules_path.write_text(json.dumps(custom_rules), encoding="utf-8")
    json_out = tmp_path / "custom_report.json"

    exit_code = run_cli(
        [
            "--target",
            str(target_dir),
            "--rules",
            str(rules_path),
            "--output-json",
            str(json_out),
        ]
    )
    assert exit_code == EXIT_SUSPICIOUS
    decoded = json.loads(json_out.read_text(encoding="utf-8"))
    assert decoded["suspicious_files"][0]["path"] == "custom.xyz"
    assert decoded["suspicious_files"][0]["severity"] == "MEDIUM"


def test_cli_error_exit_codes_without_tracebacks(tmp_path: Path, capsys: object) -> None:
    valid_dir = tmp_path / "valid"
    valid_dir.mkdir()

    # Invalid target
    code_missing_target = run_cli(["--target", str(tmp_path / "does_not_exist")])
    assert code_missing_target == EXIT_ERROR

    # Invalid rules file
    bad_rules = tmp_path / "bad_rules.json"
    bad_rules.write_text("{broken json", encoding="utf-8")
    code_bad_rules = run_cli(["--target", str(valid_dir), "--rules", str(bad_rules)])
    assert code_bad_rules == EXIT_ERROR

    # Report inside scanned target directory
    code_unsafe_report = run_cli(
        ["--target", str(valid_dir), "--output-json", str(valid_dir / "report.json")]
    )
    assert code_unsafe_report == EXIT_ERROR

    # Report destination is an existing directory
    out_dir = tmp_path / "out_dir"
    out_dir.mkdir()
    code_dir_dest = run_cli(["--target", str(valid_dir), "--output-text", str(out_dir)])
    assert code_dir_dest == EXIT_ERROR

    # Log file inside scanned target directory
    code_unsafe_log = run_cli(
        ["--target", str(valid_dir), "--log-file", str(valid_dir / "scan.log")]
    )
    assert code_unsafe_log == EXIT_ERROR

    captured = capsys.readouterr()  # type: ignore[attr-defined]
    assert "Traceback" not in captured.err
    assert "Error:" in captured.err


def test_cli_module_help_and_version() -> None:
    src_dir = str(Path(__file__).resolve().parents[2] / "src")
    env = dict(os.environ)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{existing_pp}" if existing_pp else src_dir

    help_proc = subprocess.run(
        [sys.executable, "-m", "file_scanner", "--help"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert help_proc.returncode == 0
    assert "--target" in help_proc.stdout
    assert "--output-json" in help_proc.stdout

    ver_proc = subprocess.run(
        [sys.executable, "-m", "file_scanner", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert ver_proc.returncode == 0
    assert "0.1.0" in ver_proc.stdout


def test_cli_survives_per_file_permission_error_and_reports_it(tmp_path: Path) -> None:
    target = tmp_path / "scan"
    target.mkdir()
    (target / "clean.txt").write_text("safe", encoding="utf-8")
    locked = target / "locked.txt"
    locked.write_text("unreadable", encoding="utf-8")
    json_out = tmp_path / "out" / "report.json"

    def _mock_hash(file_path: Path | str, **kwargs: object) -> str:
        if Path(file_path) == locked:
            raise FileReadError("Permission denied") from PermissionError("Access denied")
        return "a" * 64

    with patch("file_scanner.scanner.calculate_sha256", side_effect=_mock_hash):
        code = run_cli(["--target", str(target), "--output-json", str(json_out)])

    assert code == EXIT_CLEAN
    decoded = json.loads(json_out.read_text(encoding="utf-8"))
    assert decoded["summary"]["files_scanned_successfully"] == 1
    assert decoded["summary"]["error_count"] == 1
    assert decoded["errors"][0]["path"] == "locked.txt"
    assert decoded["errors"][0]["error_type"] == "PermissionError"
