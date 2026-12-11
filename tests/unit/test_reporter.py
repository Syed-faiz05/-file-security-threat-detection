"""Unit tests for JSON and human-readable report formatting and safe writing."""

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from file_scanner.exceptions import ReportWriteError
from file_scanner.models import (
    DetectionFinding,
    FileMetadata,
    ScanErrorRecord,
    ScanReport,
    Severity,
)
from file_scanner.reporter import (
    build_json_payload,
    format_json_report,
    format_text_report,
    validate_output_path,
    write_json_report,
    write_text_report,
)


def _sample_report(scan_root: Path) -> ScanReport:
    now = datetime(2026, 12, 11, 15, 0, 0, tzinfo=UTC)
    clean_meta = FileMetadata(
        path="readme.txt",
        name="readme.txt",
        extension=".txt",
        size_bytes=12,
        modified_at=now,
        sha256="a" * 64,
    )
    bad_meta = FileMetadata(
        path="sub/invoice.pdf.exe",
        name="invoice.pdf.exe",
        extension=".exe",
        size_bytes=42,
        modified_at=now,
        sha256="b" * 64,
    )
    finding = DetectionFinding(
        detector="extension",
        rule_id="EXT-DOUBLE-001",
        severity=Severity.HIGH,
        message="Deceptive double extension '.pdf.exe' detected.",
        evidence={"rule": "double_extension"},
    )
    err = ScanErrorRecord(
        path="locked.bin",
        error_type="PermissionError",
        message="Access denied",
        timestamp=now,
    )
    return ScanReport(
        target_path=str(scan_root),
        scan_id="test-scan-123",
        started_at=now,
        completed_at=now,
        total_files_scanned=2,
        total_bytes_scanned=54,
        skipped_symlinks=1,
        skipped_special_files=2,
        scanned_files=[clean_meta, bad_meta],
        findings={"sub/invoice.pdf.exe": [finding]},
        file_severities={"sub/invoice.pdf.exe": Severity.HIGH},
        severity_counts={
            Severity.LOW: 0,
            Severity.MEDIUM: 0,
            Severity.HIGH: 1,
            Severity.CRITICAL: 0,
        },
        errors=[err],
    )


def test_build_json_payload_and_format_json_report(tmp_path: Path) -> None:
    scan_dir = tmp_path / "target"
    scan_dir.mkdir()
    report = _sample_report(scan_dir)

    raw_json = format_json_report(report)
    decoded = json.loads(raw_json)

    assert decoded["schema_version"] == "1.0"
    assert decoded["scan_id"] == "test-scan-123"
    assert decoded["started_at_utc"] == "2026-12-11T15:00:00+00:00"
    assert decoded["completed_at_utc"] == "2026-12-11T15:00:00+00:00"
    assert decoded["summary"]["total_files_discovered"] == 5
    assert decoded["summary"]["files_scanned_successfully"] == 2
    assert decoded["summary"]["clean_files_count"] == 1
    assert decoded["summary"]["suspicious_files_count"] == 1
    assert decoded["summary"]["severity_counts"] == {
        "LOW": 0,
        "MEDIUM": 0,
        "HIGH": 1,
        "CRITICAL": 0,
    }
    assert decoded["summary"]["skipped"] == {"symlinks": 1, "special_files": 2}
    assert decoded["clean_files"] == ["readme.txt"]
    assert decoded["suspicious_files"][0]["path"] == "sub/invoice.pdf.exe"
    assert decoded["suspicious_files"][0]["sha256"] == "b" * 64
    assert decoded["errors"][0]["error_type"] == "PermissionError"
    assert build_json_payload(report)["summary"]["error_count"] == 1


def test_format_text_report_contains_all_sections(tmp_path: Path) -> None:
    scan_dir = tmp_path / "target"
    scan_dir.mkdir()
    text = format_text_report(_sample_report(scan_dir))

    assert "Scan ID        : test-scan-123" in text
    assert "Clean files              : 1" in text
    assert "Suspicious files         : 1" in text
    assert "[HIGH] sub/invoice.pdf.exe" in text
    assert "EXT-DOUBLE-001" in text
    assert "locked.bin (PermissionError)" in text
    assert "not proof of active malware" in text


def test_write_reports_creates_parent_dirs_and_writes_files(tmp_path: Path) -> None:
    scan_dir = tmp_path / "target"
    scan_dir.mkdir()
    report = _sample_report(scan_dir)

    json_out = write_json_report(report, tmp_path / "out" / "nested" / "report.json")
    text_out = write_text_report(report, tmp_path / "out" / "nested" / "report.txt")

    assert json_out.exists()
    assert text_out.exists()
    assert json.loads(json_out.read_text(encoding="utf-8"))["scan_id"] == "test-scan-123"
    assert "FILE SECURITY & THREAT DETECTION REPORT" in text_out.read_text(encoding="utf-8")


def test_validate_output_path_rejects_paths_inside_scan_target_and_directories(
    tmp_path: Path,
) -> None:
    scan_dir = tmp_path / "target"
    scan_dir.mkdir()

    with pytest.raises(ReportWriteError, match="inside the scanned target"):
        validate_output_path(scan_dir / "report.json", scan_dir)

    existing_dir = tmp_path / "reports_dir"
    existing_dir.mkdir()
    with pytest.raises(ReportWriteError, match="existing directory"):
        validate_output_path(existing_dir, scan_dir)
