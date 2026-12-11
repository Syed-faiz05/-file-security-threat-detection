"""Unit tests for core data models and Severity enum."""

from datetime import UTC, datetime, timedelta, timezone

import pytest

from file_scanner.models import (
    DetectionFinding,
    FileMetadata,
    ScanErrorRecord,
    ScanReport,
    Severity,
)


def test_severity_enum_values_and_ordering() -> None:
    assert [s.value for s in Severity] == ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    assert Severity.LOW < Severity.MEDIUM < Severity.HIGH < Severity.CRITICAL
    assert Severity.CRITICAL > Severity.HIGH >= Severity.MEDIUM
    assert Severity.from_str(" high ") is Severity.HIGH
    assert Severity.from_str("critical") is Severity.CRITICAL


def test_severity_from_str_rejects_invalid_value() -> None:
    with pytest.raises(ValueError, match="Invalid severity"):
        Severity.from_str("EXTREME")


def test_detection_finding_creation_and_validation() -> None:
    finding = DetectionFinding(
        detector="extension",
        rule_id="DOUBLE_EXTENSION",
        severity=Severity.HIGH,
        message="Masqueraded double extension detected",
        evidence={"extension": ".pdf.exe"},
    )
    assert finding.detector == "extension"
    assert finding.severity is Severity.HIGH
    assert finding.evidence["extension"] == ".pdf.exe"

    with pytest.raises(ValueError, match="message"):
        DetectionFinding(
            detector="extension",
            rule_id="DOUBLE_EXTENSION",
            severity=Severity.HIGH,
            message="   ",
        )


def test_file_metadata_normalizes_hash_and_utc_timestamp() -> None:
    plus_two = timezone(timedelta(hours=2))
    local_dt = datetime(2026, 12, 11, 14, 0, 0, tzinfo=plus_two)
    upper_hash = "A" * 64

    meta = FileMetadata(
        path="/scan/report.txt",
        name="report.txt",
        size_bytes=128,
        modified_at=local_dt,
        sha256=upper_hash,
    )
    assert meta.sha256 == "a" * 64
    assert meta.modified_at.tzinfo is UTC
    assert meta.modified_at.hour == 12


def test_file_metadata_rejects_naive_datetime_negative_size_and_bad_hash() -> None:
    naive_dt = datetime(2026, 12, 11, 12, 0, 0)
    with pytest.raises(ValueError, match="timezone-aware"):
        FileMetadata(
            path="/scan/a.txt",
            name="a.txt",
            size_bytes=10,
            modified_at=naive_dt,
        )

    utc_dt = datetime(2026, 12, 11, 12, 0, 0, tzinfo=UTC)
    with pytest.raises(ValueError, match="non-negative"):
        FileMetadata(
            path="/scan/a.txt",
            name="a.txt",
            size_bytes=-1,
            modified_at=utc_dt,
        )

    with pytest.raises(ValueError, match="64-character"):
        FileMetadata(
            path="/scan/a.txt",
            name="a.txt",
            size_bytes=10,
            modified_at=utc_dt,
            sha256="not-a-sha256",
        )


def test_scan_error_record_defaults_to_utc_timestamp() -> None:
    record = ScanErrorRecord(
        path="/scan/locked.bin",
        error_type="PermissionError",
        message="Access denied",
    )
    assert record.timestamp.tzinfo is UTC
    assert record.error_type == "PermissionError"


def test_scan_report_defaults_and_properties() -> None:
    finding_high = DetectionFinding(
        detector="extension",
        rule_id="DOUBLE_EXT",
        severity=Severity.HIGH,
        message="Double extension",
    )
    finding_crit = DetectionFinding(
        detector="signature",
        rule_id="SIM-HASH-001",
        severity=Severity.CRITICAL,
        message="Simulated hash match",
    )

    report = ScanReport(
        target_path="/scan",
        total_files_scanned=2,
        total_bytes_scanned=512,
        findings={"/scan/a.pdf.exe": [finding_high, finding_crit]},
        file_severities={"/scan/a.pdf.exe": Severity.CRITICAL},
        severity_counts={Severity.CRITICAL: 1},
    )

    assert report.started_at.tzinfo is UTC
    assert report.flagged_file_count == 1
    assert report.total_findings_count == 2
    assert report.highest_severity is Severity.CRITICAL
    assert report.severity_counts[Severity.LOW] == 0
    assert report.severity_counts[Severity.CRITICAL] == 1


def test_scan_report_rejects_invalid_timestamps_and_negative_counts() -> None:
    start = datetime(2026, 12, 11, 12, 0, 0, tzinfo=UTC)
    earlier = datetime(2026, 12, 11, 11, 59, 0, tzinfo=UTC)

    with pytest.raises(ValueError, match="earlier than started_at"):
        ScanReport(target_path="/scan", started_at=start, completed_at=earlier)

    with pytest.raises(ValueError, match="non-negative"):
        ScanReport(target_path="/scan", total_files_scanned=-5)
