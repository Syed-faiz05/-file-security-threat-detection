"""Deterministic risk classification and detection pipeline orchestration."""

from __future__ import annotations

import logging
from collections.abc import Mapping, Sequence
from datetime import datetime
from pathlib import Path

from file_scanner.config import RuleSet
from file_scanner.detectors.base import Detector
from file_scanner.detectors.extension import ExtensionDetector
from file_scanner.detectors.signature import SignatureDetector
from file_scanner.exceptions import FileReadError
from file_scanner.models import (
    DetectionFinding,
    FileMetadata,
    ScanErrorRecord,
    ScanReport,
    Severity,
    utc_now,
)
from file_scanner.scanner import ScanResult


def default_detectors(*, follow_symlinks: bool = False) -> tuple[Detector, ...]:
    """Return the standard ordered tuple of stateless security detectors."""
    return (
        ExtensionDetector(),
        SignatureDetector(follow_symlinks=follow_symlinks),
    )


def classify_findings(
    findings: Sequence[DetectionFinding],
    *,
    multi_finding_escalation: bool = True,
) -> Severity | None:
    """Determine the overall risk severity for a single file's findings.

    Risk classification reflects suspicious characteristics detected by rules,
    not confirmation of active malware. Clean files with zero findings return ``None``.

    Args:
        findings: Sequence of findings produced for one file.
        multi_finding_escalation: Whether multiple co-occurring findings escalate
            risk deterministically above the highest individual finding.

    Returns:
        Overall ``Severity`` level, or ``None`` if ``findings`` is empty.
    """
    if not findings:
        return None

    base_severity = max(finding.severity for finding in findings)
    if not multi_finding_escalation or len(findings) < 2:
        return base_severity

    if base_severity is Severity.LOW:
        return Severity.MEDIUM
    if base_severity is Severity.MEDIUM:
        return Severity.HIGH
    if base_severity is Severity.HIGH:
        high_count = sum(1 for finding in findings if finding.severity is Severity.HIGH)
        return Severity.CRITICAL if high_count >= 2 else Severity.HIGH
    return Severity.CRITICAL


def summarize_severity_counts(file_severities: Mapping[str, Severity]) -> dict[Severity, int]:
    """Compute per-severity file counts covering every ``Severity`` member."""
    counts: dict[Severity, int] = {severity: 0 for severity in Severity}
    for severity in file_severities.values():
        counts[severity] += 1
    return counts


def evaluate_file(
    file_meta: FileMetadata,
    rules: RuleSet,
    detectors: Sequence[Detector],
    *,
    file_path: Path | None = None,
) -> list[DetectionFinding]:
    """Run all configured detectors on a single file in deterministic order."""
    aggregated: list[DetectionFinding] = []
    for detector in detectors:
        aggregated.extend(detector.analyze(file_meta, rules, file_path=file_path))
    return aggregated


def classify_scan(
    scan_result: ScanResult,
    rules: RuleSet,
    *,
    detectors: Sequence[Detector] | None = None,
    started_at: datetime | None = None,
    logger: logging.Logger | None = None,
) -> ScanReport:
    """Execute detection and risk classification across all files in a ``ScanResult``.

    Args:
        scan_result: Read-only directory scan output from ``scan_directory``.
        rules: Validated detection and classification configuration.
        detectors: Optional sequence of detectors (defaults to extension + signature).
        started_at: Optional UTC timestamp when the scan started.
        logger: Optional logger for classification summaries and non-fatal read errors.

    Returns:
        Populated ``ScanReport`` containing findings, severities, counts, and errors.
    """
    scan_start = utc_now() if started_at is None else started_at
    active_detectors = default_detectors() if detectors is None else tuple(detectors)
    root_path = Path(scan_result.target_path)

    findings_by_file: dict[str, list[DetectionFinding]] = {}
    file_severities: dict[str, Severity] = {}
    errors: list[ScanErrorRecord] = list(scan_result.errors)

    for file_meta in scan_result.files:
        disk_path = root_path / file_meta.path
        try:
            file_findings = evaluate_file(
                file_meta,
                rules,
                active_detectors,
                file_path=disk_path,
            )
        except FileReadError as exc:
            root_exc = exc.__cause__ if exc.__cause__ else exc
            error_type = type(root_exc).__name__
            errors.append(
                ScanErrorRecord(
                    path=file_meta.path,
                    error_type=error_type,
                    message=str(exc),
                )
            )
            if logger is not None:
                logger.warning(
                    "Detection read error on '%s' (%s): %s",
                    file_meta.path,
                    error_type,
                    exc,
                )
            continue

        if file_findings:
            overall = classify_findings(
                file_findings,
                multi_finding_escalation=rules.multi_finding_escalation,
            )
            if overall is not None:
                findings_by_file[file_meta.path] = file_findings
                file_severities[file_meta.path] = overall

    severity_counts = summarize_severity_counts(file_severities)
    completed_at = utc_now()
    if completed_at < scan_start:
        completed_at = scan_start

    if logger is not None:
        logger.info(
            "Classification finished: %d flagged file(s) (LOW=%d, MEDIUM=%d, HIGH=%d, CRITICAL=%d)",
            len(file_severities),
            severity_counts[Severity.LOW],
            severity_counts[Severity.MEDIUM],
            severity_counts[Severity.HIGH],
            severity_counts[Severity.CRITICAL],
        )

    return ScanReport(
        target_path=scan_result.target_path,
        started_at=scan_start,
        completed_at=completed_at,
        schema_version=rules.schema_version,
        total_files_scanned=len(scan_result.files),
        total_bytes_scanned=scan_result.total_bytes,
        skipped_symlinks=scan_result.skipped_symlinks,
        skipped_special_files=scan_result.skipped_special_files,
        scanned_files=list(scan_result.files),
        findings=findings_by_file,
        file_severities=file_severities,
        severity_counts=severity_counts,
        errors=errors,
    )
