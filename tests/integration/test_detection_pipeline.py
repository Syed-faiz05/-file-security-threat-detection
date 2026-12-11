"""Integration tests for the scan -> detect -> classify pipeline."""

from pathlib import Path

from file_scanner.classifier import classify_scan
from file_scanner.config import load_rules
from file_scanner.models import Severity
from file_scanner.scanner import scan_directory


def _snapshot_tree(root: Path) -> dict[str, tuple[bytes, int]]:
    snapshot: dict[str, tuple[bytes, int]] = {}
    for item in sorted(root.rglob("*")):
        if item.is_file():
            rel = item.relative_to(root).as_posix()
            snapshot[rel] = (item.read_bytes(), item.stat().st_mtime_ns)
    return snapshot


def test_full_detection_and_classification_pipeline_preserves_files(tmp_path: Path) -> None:
    # Clean files
    (tmp_path / "readme.txt").write_text("Clean documentation.", encoding="utf-8")
    (tmp_path / ".gitignore").write_text("*.pyc\n", encoding="utf-8")
    (tmp_path / ".env.local").write_text("MODE=dev\n", encoding="utf-8")
    (tmp_path / "bundle.tar.gz").write_bytes(b"simulated archive header")

    # Suspicious extension files
    sub = tmp_path / "incoming"
    sub.mkdir()
    (sub / "archive.zip").write_bytes(b"PK\x03\x04dummy")
    (sub / "setup.ps1").write_text("Write-Output 'harmless'", encoding="utf-8")
    (sub / "invoice.pdf.exe").write_text("harmless double ext fixture", encoding="utf-8")
    (sub / "photo.jpg.vbs").write_text("harmless double ext fixture", encoding="utf-8")

    # Simulated signature fixtures (100% harmless synthetic payloads)
    (sub / "sim_hash.txt").write_bytes(b"SIMULATED-THREAT-FIXTURE-DO-NOT-EXECUTE-V1")
    (sub / "sim_marker.txt").write_text(
        "Benign wrapper around SIMULATED-THREAT-TEST-SIGNATURE-V1 marker.",
        encoding="utf-8",
    )

    before = _snapshot_tree(tmp_path)
    rules = load_rules()
    scan_result = scan_directory(tmp_path, compute_hashes=True)
    report = classify_scan(scan_result, rules)
    after = _snapshot_tree(tmp_path)

    # Strict read-only verification
    assert before == after
    assert report.errors == []
    assert report.total_files_scanned == 10

    # Clean files must remain unflagged
    for clean_path in ("readme.txt", ".gitignore", ".env.local", "bundle.tar.gz"):
        assert clean_path not in report.findings
        assert clean_path not in report.file_severities

    # Flagged files receive expected severities
    assert report.file_severities["incoming/archive.zip"] is Severity.LOW
    assert report.file_severities["incoming/setup.ps1"] is Severity.MEDIUM
    assert report.file_severities["incoming/invoice.pdf.exe"] is Severity.HIGH
    assert report.file_severities["incoming/photo.jpg.vbs"] is Severity.HIGH
    assert report.file_severities["incoming/sim_hash.txt"] is Severity.CRITICAL
    assert report.file_severities["incoming/sim_marker.txt"] is Severity.CRITICAL

    assert report.flagged_file_count == 6
    assert report.highest_severity is Severity.CRITICAL
    assert report.severity_counts == {
        Severity.LOW: 1,
        Severity.MEDIUM: 1,
        Severity.HIGH: 2,
        Severity.CRITICAL: 2,
    }
