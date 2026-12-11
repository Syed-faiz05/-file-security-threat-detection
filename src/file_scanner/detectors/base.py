"""Common interface for stateless file security detectors."""

from __future__ import annotations

from pathlib import Path
from typing import Protocol, runtime_checkable

from file_scanner.config import RuleSet
from file_scanner.models import DetectionFinding, FileMetadata


@runtime_checkable
class Detector(Protocol):
    """Protocol implemented by all stateless security detectors."""

    @property
    def name(self) -> str:
        """Short unique identifier for this detector (e.g., ``'extension'``)."""
        ...

    def analyze(
        self,
        file_meta: FileMetadata,
        rules: RuleSet,
        *,
        file_path: Path | None = None,
    ) -> list[DetectionFinding]:
        """Inspect a single file's metadata (and optionally file content) against rules.

        Detectors must remain stateless, read-only, and side-effect free.

        Args:
            file_meta: Metadata collected for the file being inspected.
            rules: Validated rule configuration.
            file_path: Optional path to the file on disk for bounded read-only checks.

        Returns:
            List of ``DetectionFinding`` instances (empty if nothing suspicious matched).
        """
        ...
