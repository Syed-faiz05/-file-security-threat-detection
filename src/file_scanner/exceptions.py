"""Domain-specific exceptions for the file security scanner."""


class ScannerError(Exception):
    """Base exception for all file security scanner errors."""


class ConfigError(ScannerError):
    """Raised when a rule configuration file is missing, malformed, or invalid."""


class InvalidTargetError(ScannerError):
    """Raised when the requested scan target is invalid or inaccessible."""


class FileReadError(ScannerError):
    """Raised when a file cannot be safely opened or read."""


class ReportWriteError(ScannerError):
    """Raised when a scan report cannot be serialized or written to disk."""
