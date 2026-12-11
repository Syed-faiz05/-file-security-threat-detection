"""Automated File Security & Threat Detection System."""

from file_scanner.config import RuleSet, load_rules
from file_scanner.exceptions import (
    ConfigError,
    FileReadError,
    InvalidTargetError,
    ReportWriteError,
    ScannerError,
)
from file_scanner.logger import setup_logger
from file_scanner.models import (
    DetectionFinding,
    FileMetadata,
    ScanErrorRecord,
    ScanReport,
    Severity,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "ConfigError",
    "DetectionFinding",
    "FileMetadata",
    "FileReadError",
    "InvalidTargetError",
    "ReportWriteError",
    "RuleSet",
    "ScanErrorRecord",
    "ScanReport",
    "ScannerError",
    "Severity",
    "load_rules",
    "setup_logger",
]
