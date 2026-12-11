"""Unit tests for the suspicious extension and double-extension detector."""

from datetime import UTC, datetime

import pytest

from file_scanner.config import RuleSet, load_rules
from file_scanner.detectors.base import Detector
from file_scanner.detectors.extension import ExtensionDetector
from file_scanner.models import FileMetadata, Severity


def _meta(filename: str) -> FileMetadata:
    return FileMetadata(
        path=filename,
        name=filename,
        size_bytes=64,
        modified_at=datetime(2026, 12, 11, 12, 0, 0, tzinfo=UTC),
        extension="",
    )


@pytest.fixture()
def rules() -> RuleSet:
    return load_rules()


def test_extension_detector_satisfies_protocol() -> None:
    detector = ExtensionDetector()
    assert isinstance(detector, Detector)
    assert detector.name == "extension"


@pytest.mark.parametrize(
    "filename",
    ["tool.exe", "setup.bat", "deploy.ps1", "run.sh", "helper.vbs"],
)
def test_extension_detector_flags_configured_high_risk_extensions(
    filename: str,
    rules: RuleSet,
) -> None:
    findings = ExtensionDetector().analyze(_meta(filename), rules)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "EXT-HIGH-001"
    assert finding.severity is Severity.MEDIUM
    assert "does not confirm malware" in finding.message.lower()
    assert "reason" in finding.evidence


def test_extension_detector_handles_uppercase_extensions(rules: RuleSet) -> None:
    findings = ExtensionDetector().analyze(_meta("PAYLOAD.EXE"), rules)
    assert len(findings) == 1
    assert findings[0].rule_id == "EXT-HIGH-001"
    assert findings[0].evidence["matched_extension"] == ".exe"

    double_findings = ExtensionDetector().analyze(_meta("INVOICE.PDF.EXE"), rules)
    assert len(double_findings) == 1
    assert double_findings[0].rule_id == "EXT-DOUBLE-001"
    assert double_findings[0].severity is Severity.HIGH


@pytest.mark.parametrize("filename", ["invoice.pdf.exe", "photo.jpg.vbs"])
def test_extension_detector_flags_deceptive_double_extensions(
    filename: str,
    rules: RuleSet,
) -> None:
    findings = ExtensionDetector().analyze(_meta(filename), rules)
    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "EXT-DOUBLE-001"
    assert finding.severity is Severity.HIGH
    assert "does not confirm malware" in finding.message.lower()
    assert finding.evidence["rule"] == "double_extension"


@pytest.mark.parametrize(
    "filename",
    [
        ".gitignore",
        ".env.local",
        "backup.tar.gz",
        "ARCHIVE.TAR.GZ",
        "notes.txt",
        "report.pdf",
        "Makefile",
    ],
)
def test_extension_detector_ignores_dotfiles_compound_and_clean_files(
    filename: str,
    rules: RuleSet,
) -> None:
    findings = ExtensionDetector().analyze(_meta(filename), rules)
    assert findings == []


def test_extension_detector_flags_medium_risk_archive_as_low(rules: RuleSet) -> None:
    findings = ExtensionDetector().analyze(_meta("bundle.zip"), rules)
    assert len(findings) == 1
    assert findings[0].rule_id == "EXT-MED-001"
    assert findings[0].severity is Severity.LOW


def test_extension_detector_flags_compound_archive_ending_in_executable(rules: RuleSet) -> None:
    findings = ExtensionDetector().analyze(_meta("archive.tar.gz.exe"), rules)
    assert len(findings) == 1
    assert findings[0].rule_id == "EXT-HIGH-001"
    assert findings[0].severity is Severity.MEDIUM
