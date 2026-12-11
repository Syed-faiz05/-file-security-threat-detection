"""Core typed data models for file scanning, findings, errors, and reports."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from uuid import uuid4

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def sanitize_text(text: str) -> str:
    """Replace control and non-printable characters to prevent terminal/log injection."""
    return "".join(ch if ch.isprintable() and ch not in "\r\n\t" else "?" for ch in text)


def utc_now() -> datetime:
    """Return the current timezone-aware UTC timestamp."""
    return datetime.now(UTC)


def ensure_utc(value: datetime, field_name: str = "timestamp") -> datetime:
    """Validate that a datetime is timezone-aware and normalize it to UTC.

    Args:
        value: Datetime object to validate.
        field_name: Field label used in validation error messages.

    Returns:
        A timezone-aware datetime converted to UTC.

    Raises:
        TypeError: If ``value`` is not a ``datetime`` instance.
        ValueError: If ``value`` is timezone-naive.
    """
    if not isinstance(value, datetime):
        raise TypeError(f"{field_name} must be a datetime instance.")
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware (UTC).")
    return value.astimezone(UTC)


def _require_non_empty_str(value: str, field_name: str) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field_name} must be a string.")
    stripped = value.strip()
    if not stripped:
        raise ValueError(f"{field_name} must not be empty.")
    return stripped


class Severity(StrEnum):
    """Normalized threat severity levels ordered from lowest to highest risk."""

    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

    @property
    def rank(self) -> int:
        """Numeric rank used to compare severities deterministically."""
        ranks = {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }
        return ranks[self]

    @classmethod
    def from_str(cls, raw_value: str) -> Severity:
        """Parse a severity string case-insensitively.

        Args:
            raw_value: String representation such as ``"high"`` or ``"CRITICAL"``.

        Returns:
            Matching ``Severity`` enum member.

        Raises:
            ValueError: If the string does not match a valid severity level.
        """
        if not isinstance(raw_value, str):
            raise ValueError("Severity value must be a string.")
        normalized = raw_value.strip().upper()
        try:
            return cls(normalized)
        except ValueError as exc:
            valid = ", ".join(member.value for member in cls)
            raise ValueError(f"Invalid severity '{raw_value}'. Expected one of: {valid}.") from exc

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank

    def __le__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank <= other.rank

    def __gt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank > other.rank

    def __ge__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank >= other.rank


@dataclass(frozen=True, slots=True)
class DetectionFinding:
    """Single security finding emitted by a detector for a scanned file."""

    detector: str
    rule_id: str
    severity: Severity
    message: str
    evidence: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "detector", _require_non_empty_str(self.detector, "detector"))
        object.__setattr__(self, "rule_id", _require_non_empty_str(self.rule_id, "rule_id"))
        object.__setattr__(self, "message", _require_non_empty_str(self.message, "message"))
        if not isinstance(self.severity, Severity):
            raise TypeError("severity must be a Severity enum member.")
        if not isinstance(self.evidence, dict):
            raise TypeError("evidence must be a dictionary.")
        for key, val in self.evidence.items():
            if not isinstance(key, str) or not isinstance(val, str):
                raise TypeError("evidence keys and values must be strings.")


@dataclass(frozen=True, slots=True)
class FileMetadata:
    """Read-only metadata and optional SHA-256 digest collected for a file."""

    path: str
    name: str
    size_bytes: int
    modified_at: datetime
    extension: str = ""
    sha256: str | None = None
    is_symlink: bool = False

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", _require_non_empty_str(self.path, "path"))
        object.__setattr__(self, "name", _require_non_empty_str(self.name, "name"))
        if not isinstance(self.extension, str):
            raise TypeError("extension must be a string.")
        object.__setattr__(self, "extension", self.extension.strip().lower())
        if isinstance(self.size_bytes, bool) or not isinstance(self.size_bytes, int):
            raise TypeError("size_bytes must be an integer.")
        if self.size_bytes < 0:
            raise ValueError("size_bytes must be non-negative.")
        object.__setattr__(
            self, "modified_at", ensure_utc(self.modified_at, field_name="modified_at")
        )
        if not isinstance(self.is_symlink, bool):
            raise TypeError("is_symlink must be a boolean.")
        if self.sha256 is not None:
            if not isinstance(self.sha256, str):
                raise TypeError("sha256 must be a string or None.")
            normalized_hash = self.sha256.strip().lower()
            if not _SHA256_HEX_RE.fullmatch(normalized_hash):
                raise ValueError("sha256 must be a 64-character hexadecimal string.")
            object.__setattr__(self, "sha256", normalized_hash)


@dataclass(frozen=True, slots=True)
class ScanErrorRecord:
    """Structured record for a non-fatal error encountered during scanning."""

    path: str
    error_type: str
    message: str
    timestamp: datetime = field(default_factory=utc_now)

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", _require_non_empty_str(self.path, "path"))
        object.__setattr__(
            self, "error_type", _require_non_empty_str(self.error_type, "error_type")
        )
        object.__setattr__(self, "message", _require_non_empty_str(self.message, "message"))
        object.__setattr__(self, "timestamp", ensure_utc(self.timestamp, field_name="timestamp"))


def _default_severity_counts() -> dict[Severity, int]:
    return {severity: 0 for severity in Severity}


def _default_scan_id() -> str:
    return str(uuid4())


@dataclass(slots=True)
class ScanReport:
    """Aggregated scan results, findings, severity distribution, and errors."""

    target_path: str
    scan_id: str = field(default_factory=_default_scan_id)
    started_at: datetime = field(default_factory=utc_now)
    completed_at: datetime | None = None
    schema_version: str = "1.0"
    total_files_scanned: int = 0
    total_bytes_scanned: int = 0
    skipped_symlinks: int = 0
    skipped_special_files: int = 0
    scanned_files: list[FileMetadata] = field(default_factory=list)
    findings: dict[str, list[DetectionFinding]] = field(default_factory=dict)
    file_severities: dict[str, Severity] = field(default_factory=dict)
    severity_counts: dict[Severity, int] = field(default_factory=_default_severity_counts)
    errors: list[ScanErrorRecord] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.target_path = _require_non_empty_str(self.target_path, "target_path")
        self.scan_id = _require_non_empty_str(self.scan_id, "scan_id")
        self.schema_version = _require_non_empty_str(self.schema_version, "schema_version")
        self.started_at = ensure_utc(self.started_at, field_name="started_at")
        if self.completed_at is not None:
            self.completed_at = ensure_utc(self.completed_at, field_name="completed_at")
            if self.completed_at < self.started_at:
                raise ValueError("completed_at cannot be earlier than started_at.")
        for int_field in (
            "total_files_scanned",
            "total_bytes_scanned",
            "skipped_symlinks",
            "skipped_special_files",
        ):
            val = getattr(self, int_field)
            if isinstance(val, bool) or not isinstance(val, int) or val < 0:
                raise ValueError(f"{int_field} must be a non-negative integer.")

        normalized_counts = _default_severity_counts()
        for severity, count in self.severity_counts.items():
            if not isinstance(severity, Severity):
                raise TypeError("severity_counts keys must be Severity members.")
            if isinstance(count, bool) or not isinstance(count, int) or count < 0:
                raise ValueError("severity_counts values must be non-negative integers.")
            normalized_counts[severity] = count
        self.severity_counts = normalized_counts

    @property
    def flagged_file_count(self) -> int:
        """Number of files that produced at least one finding."""
        return sum(1 for file_findings in self.findings.values() if file_findings)

    @property
    def clean_file_count(self) -> int:
        """Number of scanned files with zero findings."""
        return max(0, self.total_files_scanned - self.flagged_file_count)

    @property
    def total_findings_count(self) -> int:
        """Total number of findings across all scanned files."""
        return sum(len(file_findings) for file_findings in self.findings.values())

    @property
    def highest_severity(self) -> Severity | None:
        """Highest severity observed across all flagged files, or None if clean."""
        if not self.file_severities:
            return None
        return max(self.file_severities.values())
