"""Detector for suspicious single extensions and deceptive double extensions."""

from __future__ import annotations

from pathlib import Path

from file_scanner.config import RuleSet
from file_scanner.models import DetectionFinding, FileMetadata


class ExtensionDetector:
    """Stateless detector inspecting file extensions for suspicious characteristics.

    Extension matches indicate suspicious naming patterns that warrant inspection;
    they do not confirm that a file contains malware.
    """

    @property
    def name(self) -> str:
        """Unique detector identifier."""
        return "extension"

    def analyze(
        self,
        file_meta: FileMetadata,
        rules: RuleSet,
        *,
        file_path: Path | None = None,
    ) -> list[DetectionFinding]:
        """Inspect a file's extension(s) against configured rules.

        Handles case normalization, Unix dotfiles (such as ``.gitignore`` and
        ``.env.local``), and legitimate compound extensions (such as ``.tar.gz``).
        """
        del file_path  # Extension inspection relies purely on metadata.

        normalized_name = file_meta.name.strip().lower()
        suffixes = Path(normalized_name).suffixes
        if not suffixes:
            return []

        if len(suffixes) >= 2:
            compound_tail = "".join(suffixes[-2:])
            if compound_tail in rules.benign_compound_extensions:
                return []

            penultimate = suffixes[-2]
            final_ext = suffixes[-1]
            if (
                penultimate in rules.benign_document_extensions
                and final_ext in rules.high_risk_extensions
            ):
                return [
                    DetectionFinding(
                        detector=self.name,
                        rule_id="EXT-DOUBLE-001",
                        severity=rules.double_extension_severity,
                        message=(
                            f"Deceptive double extension '{penultimate}{final_ext}' detected; "
                            "extension pattern is suspicious but does not confirm malware."
                        ),
                        evidence={
                            "rule": "double_extension",
                            "matched_extension": f"{penultimate}{final_ext}",
                            "reason": (
                                "Benign document extension followed by a high-risk "
                                "executable or script extension"
                            ),
                        },
                    )
                ]

        final_ext = suffixes[-1]
        if final_ext in rules.high_risk_extensions:
            return [
                DetectionFinding(
                    detector=self.name,
                    rule_id="EXT-HIGH-001",
                    severity=rules.high_risk_extension_severity,
                    message=(
                        f"Suspicious executable or script extension '{final_ext}' detected; "
                        "extension alone does not confirm malware."
                    ),
                    evidence={
                        "rule": "high_risk_extension",
                        "matched_extension": final_ext,
                        "reason": "Extension is configured in suspicious_extensions.high_risk",
                    },
                )
            ]

        if final_ext in rules.medium_risk_extensions:
            return [
                DetectionFinding(
                    detector=self.name,
                    rule_id="EXT-MED-001",
                    severity=rules.medium_risk_extension_severity,
                    message=(
                        f"Moderate-risk archive or macro-capable extension '{final_ext}' "
                        "detected; extension alone does not confirm malware."
                    ),
                    evidence={
                        "rule": "medium_risk_extension",
                        "matched_extension": final_ext,
                        "reason": "Extension is configured in suspicious_extensions.medium_risk",
                    },
                )
            ]

        return []
