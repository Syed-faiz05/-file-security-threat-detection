"""JSON and human-readable security report formatters and safe file writers."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from file_scanner.exceptions import ReportWriteError
from file_scanner.models import DetectionFinding, ScanReport, Severity, sanitize_text

_DISCLAIMER = (
    "Notice: Reported findings indicate suspicious characteristics or harmless "
    "simulated test indicators only; they are not proof of active malware."
)


def _format_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return dt.astimezone(UTC).isoformat(timespec="seconds")


def _finding_to_dict(finding: DetectionFinding) -> dict[str, object]:
    return {
        "detector": finding.detector,
        "rule_id": finding.rule_id,
        "severity": finding.severity.value,
        "message": sanitize_text(finding.message),
        "evidence": {
            sanitize_text(key): sanitize_text(val) for key, val in finding.evidence.items()
        },
    }


def validate_output_path(output_path: Path | str, scan_target: Path | str) -> Path:
    """Ensure an output path is valid and never located inside the scanned target directory.

    Args:
        output_path: Desired destination file path for a report or log.
        scan_target: Root directory being scanned.

    Returns:
        Resolved destination ``Path``.

    Raises:
        ReportWriteError: If the destination is inside ``scan_target``, is an existing
            directory, or cannot be resolved safely.
    """
    raw_str = str(output_path)
    if not raw_str.strip():
        raise ReportWriteError("Output path must not be empty.")
    if "\x00" in raw_str or "\x00" in str(scan_target):
        raise ReportWriteError("Output or target path contains an unsafe null byte.")

    raw_output = Path(output_path)
    safe_output = sanitize_text(raw_str)

    try:
        if raw_output.is_symlink():
            raise ReportWriteError(f"Refusing to write output to a symbolic link: '{safe_output}'.")
        resolved_output = raw_output.resolve()
        resolved_target = Path(scan_target).resolve()
    except (OSError, ValueError) as exc:
        raise ReportWriteError(f"Unable to resolve output path '{safe_output}': {exc}") from exc

    if resolved_output == resolved_target or resolved_output.is_relative_to(resolved_target):
        raise ReportWriteError(
            f"Refusing to write output inside the scanned target directory: '{safe_output}'."
        )

    if resolved_output.exists() and resolved_output.is_dir():
        raise ReportWriteError(f"Output destination is an existing directory: '{safe_output}'.")

    return resolved_output


def build_json_payload(report: ScanReport) -> dict[str, object]:
    """Convert a ``ScanReport`` into a schema-consistent JSON-serializable dictionary."""
    clean_files: list[str] = []
    suspicious_files: list[dict[str, object]] = []
    files_payload: list[dict[str, object]] = []

    for file_meta in report.scanned_files:
        safe_rel_path = sanitize_text(file_meta.path)
        file_findings = report.findings.get(file_meta.path, [])
        file_severity = report.file_severities.get(file_meta.path)
        serialized_findings = [_finding_to_dict(item) for item in file_findings]

        if file_findings and file_severity is not None:
            status = "SUSPICIOUS"
            suspicious_files.append(
                {
                    "path": safe_rel_path,
                    "sha256": file_meta.sha256,
                    "severity": file_severity.value,
                    "findings": serialized_findings,
                }
            )
        else:
            status = "CLEAN"
            clean_files.append(safe_rel_path)

        files_payload.append(
            {
                "path": safe_rel_path,
                "name": sanitize_text(file_meta.name),
                "extension": sanitize_text(file_meta.extension),
                "size_bytes": file_meta.size_bytes,
                "modified_at_utc": _format_utc(file_meta.modified_at),
                "sha256": file_meta.sha256,
                "status": status,
                "severity": file_severity.value if file_severity is not None else None,
                "findings": serialized_findings,
            }
        )

    total_discovered = (
        report.total_files_scanned + report.skipped_symlinks + report.skipped_special_files
    )

    return {
        "schema_version": report.schema_version,
        "scan_id": report.scan_id,
        "started_at_utc": _format_utc(report.started_at),
        "completed_at_utc": _format_utc(report.completed_at),
        "target_directory": sanitize_text(report.target_path),
        "notice": _DISCLAIMER,
        "summary": {
            "total_files_discovered": total_discovered,
            "files_scanned_successfully": report.total_files_scanned,
            "clean_files_count": report.clean_file_count,
            "suspicious_files_count": report.flagged_file_count,
            "total_findings_count": report.total_findings_count,
            "total_bytes_scanned": report.total_bytes_scanned,
            "highest_severity": (
                report.highest_severity.value if report.highest_severity is not None else None
            ),
            "severity_counts": {
                severity.value: report.severity_counts.get(severity, 0) for severity in Severity
            },
            "skipped": {
                "symlinks": report.skipped_symlinks,
                "special_files": report.skipped_special_files,
            },
            "error_count": len(report.errors),
        },
        "clean_files": clean_files,
        "suspicious_files": suspicious_files,
        "files": files_payload,
        "errors": [
            {
                "path": sanitize_text(err.path),
                "error_type": sanitize_text(err.error_type),
                "message": sanitize_text(err.message),
                "timestamp_utc": _format_utc(err.timestamp),
            }
            for err in report.errors
        ],
    }


def format_json_report(report: ScanReport) -> str:
    """Serialize a ``ScanReport`` to a pretty-printed UTF-8 JSON string."""
    payload = build_json_payload(report)
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def format_text_report(report: ScanReport) -> str:
    """Render a human-readable terminal and text summary for a ``ScanReport``."""
    total_discovered = (
        report.total_files_scanned + report.skipped_symlinks + report.skipped_special_files
    )
    meta_by_path = {item.path: item for item in report.scanned_files}

    lines: list[str] = [
        "=" * 72,
        "FILE SECURITY & THREAT DETECTION REPORT",
        "=" * 72,
        f"Scan ID        : {report.scan_id}",
        f"Schema Version : {report.schema_version}",
        f"Target         : {sanitize_text(report.target_path)}",
        f"Started (UTC)  : {_format_utc(report.started_at)}",
        f"Completed (UTC): {_format_utc(report.completed_at) or 'N/A'}",
        "",
        "SUMMARY",
        "-" * 72,
        f"Total entries discovered : {total_discovered}",
        f"Files scanned            : {report.total_files_scanned}",
        f"Clean files              : {report.clean_file_count}",
        f"Suspicious files         : {report.flagged_file_count}",
        f"Skipped symlinks         : {report.skipped_symlinks}",
        f"Skipped special files    : {report.skipped_special_files}",
        f"Scan errors              : {len(report.errors)}",
        f"Total bytes scanned      : {report.total_bytes_scanned}",
        "",
        "SEVERITY BREAKDOWN",
        "-" * 72,
    ]

    for severity in Severity:
        count = report.severity_counts.get(severity, 0)
        lines.append(f"  {severity.value:<8}: {count}")

    lines.extend(["", "FINDINGS", "-" * 72])
    if not report.findings:
        lines.append("  No suspicious indicators detected.")
    else:
        for file_path in sorted(report.findings.keys()):
            file_findings = report.findings[file_path]
            overall = report.file_severities.get(file_path)
            sha256 = meta_by_path[file_path].sha256 if file_path in meta_by_path else None
            severity_label = overall.value if overall is not None else "UNKNOWN"
            lines.append(f"  [{severity_label}] {sanitize_text(file_path)}")
            if sha256:
                lines.append(f"    SHA-256: {sha256}")
            for finding in file_findings:
                lines.append(
                    f"    - ({finding.severity.value}) {finding.rule_id} "
                    f"[{finding.detector}]: {sanitize_text(finding.message)}"
                )

    lines.extend(["", "ERRORS & WARNINGS", "-" * 72])
    if not report.errors:
        lines.append("  None.")
    else:
        for err in report.errors:
            lines.append(
                f"  - [{_format_utc(err.timestamp)}] {sanitize_text(err.path)} "
                f"({err.error_type}): {sanitize_text(err.message)}"
            )

    lines.extend(["", _DISCLAIMER, "=" * 72])
    return "\n".join(lines) + "\n"


def _write_text_safely(destination: Path, content: str) -> Path:
    try:
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(content, encoding="utf-8")
    except OSError as exc:
        raise ReportWriteError(f"Failed to write report to '{destination}': {exc}") from exc
    return destination


def write_json_report(report: ScanReport, output_path: Path | str) -> Path:
    """Validate destination safety and write the JSON report to disk."""
    safe_dest = validate_output_path(output_path, report.target_path)
    return _write_text_safely(safe_dest, format_json_report(report))


def write_text_report(report: ScanReport, output_path: Path | str) -> Path:
    """Validate destination safety and write the human-readable report to disk."""
    safe_dest = validate_output_path(output_path, report.target_path)
    return _write_text_safely(safe_dest, format_text_report(report))
