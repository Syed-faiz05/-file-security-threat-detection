"""Unit tests for the harmless simulated signature detector."""

import hashlib
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from file_scanner.config import RuleSet, load_rules
from file_scanner.detectors.base import Detector
from file_scanner.detectors.signature import SignatureDetector
from file_scanner.exceptions import FileReadError
from file_scanner.models import FileMetadata, Severity

SIMULATED_MARKER = "SIMULATED-THREAT-TEST-SIGNATURE-V1"


def _meta(name: str, *, sha256: str | None = None, size_bytes: int = 64) -> FileMetadata:
    return FileMetadata(
        path=name,
        name=name,
        size_bytes=size_bytes,
        modified_at=datetime(2026, 12, 11, 12, 0, 0, tzinfo=UTC),
        sha256=sha256,
    )


@pytest.fixture()
def rules() -> RuleSet:
    return load_rules()


def test_signature_detector_satisfies_protocol() -> None:
    detector = SignatureDetector()
    assert isinstance(detector, Detector)
    assert detector.name == "signature"


def test_signature_detector_matches_exact_simulated_sha256(rules: RuleSet) -> None:
    target_hash = rules.hash_signatures[0].sha256
    findings = SignatureDetector().analyze(_meta("fixture.txt", sha256=target_hash), rules)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == rules.hash_signatures[0].id
    assert finding.severity is Severity.CRITICAL
    assert finding.evidence["simulated_only"] == "true"
    assert "simulated" in finding.message.lower()


def test_signature_detector_ignores_non_matching_hash(rules: RuleSet) -> None:
    benign_hash = hashlib.sha256(b"completely harmless file").hexdigest()
    findings = SignatureDetector().analyze(_meta("clean.txt", sha256=benign_hash), rules)
    assert findings == []


def test_signature_detector_matches_custom_simulated_marker(
    tmp_path: Path,
    rules: RuleSet,
) -> None:
    sample = tmp_path / "marker.txt"
    payload = f"header line\n{SIMULATED_MARKER}\nfooter\n".encode()
    sample.write_bytes(payload)

    meta = _meta("marker.txt", sha256=hashlib.sha256(payload).hexdigest(), size_bytes=len(payload))
    findings = SignatureDetector().analyze(meta, rules, file_path=sample)

    assert len(findings) == 1
    finding = findings[0]
    assert finding.rule_id == "SIM-PAT-001"
    assert finding.severity is Severity.CRITICAL
    assert finding.evidence["indicator_type"] == "simulated_content_marker"
    assert finding.evidence["simulated_only"] == "true"


def test_signature_detector_enforces_max_scan_bytes_boundary(
    tmp_path: Path,
    rules: RuleSet,
) -> None:
    bounded_rules = replace(rules, max_file_scan_bytes=64)
    sample = tmp_path / "boundary.txt"

    # Marker placed strictly beyond the 64-byte inspection limit must not be read/matched
    payload_outside = (b"A" * 100) + SIMULATED_MARKER.encode("utf-8")
    sample.write_bytes(payload_outside)
    findings_outside = SignatureDetector().analyze(
        _meta("boundary.txt", size_bytes=len(payload_outside)),
        bounded_rules,
        file_path=sample,
    )
    assert findings_outside == []

    # Marker placed strictly inside the 64-byte limit must match
    payload_inside = b"ok:" + SIMULATED_MARKER.encode("utf-8") + (b"Z" * 100)
    sample.write_bytes(payload_inside)
    findings_inside = SignatureDetector().analyze(
        _meta("boundary.txt", size_bytes=len(payload_inside)),
        bounded_rules,
        file_path=sample,
    )
    assert len(findings_inside) == 1
    assert findings_inside[0].rule_id == "SIM-PAT-001"


def test_signature_detector_matches_marker_across_chunk_boundary(
    tmp_path: Path,
    rules: RuleSet,
) -> None:
    sample = tmp_path / "split_marker.txt"
    payload = (b"X" * 10) + SIMULATED_MARKER.encode("utf-8") + (b"Y" * 20)
    sample.write_bytes(payload)

    # Small chunk size forces marker to span multiple chunks
    detector = SignatureDetector(chunk_size=16)
    findings = detector.analyze(
        _meta("split_marker.txt", size_bytes=len(payload)),
        rules,
        file_path=sample,
    )

    assert len(findings) == 1
    assert findings[0].rule_id == "SIM-PAT-001"


def test_signature_detector_missing_file_raises_file_read_error(
    tmp_path: Path,
    rules: RuleSet,
) -> None:
    missing = tmp_path / "missing.txt"
    with pytest.raises(FileReadError, match="Unable to inspect"):
        SignatureDetector().analyze(_meta("missing.txt"), rules, file_path=missing)


def test_signature_detector_rejects_directory_and_null_byte_path(
    tmp_path: Path,
    rules: RuleSet,
) -> None:
    with pytest.raises(FileReadError, match="non-regular"):
        SignatureDetector().analyze(_meta("dir"), rules, file_path=tmp_path)

    with pytest.raises(FileReadError, match="null byte"):
        SignatureDetector().analyze(_meta("bad"), rules, file_path=Path("bad\x00.txt"))
