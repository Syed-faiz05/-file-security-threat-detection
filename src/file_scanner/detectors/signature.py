"""Detector for harmless simulated SHA-256 and bounded content test signatures."""

from __future__ import annotations

import stat
from pathlib import Path

from file_scanner.config import PatternSignatureRule, RuleSet
from file_scanner.exceptions import FileReadError
from file_scanner.hasher import CHUNK_SIZE
from file_scanner.models import DetectionFinding, FileMetadata, sanitize_text


class SignatureDetector:
    """Stateless detector matching harmless simulated hashes and bounded text markers.

    All signatures are synthetic test indicators designed exclusively for safe
    defensive validation and never execute or store real malware payloads.
    """

    def __init__(self, *, chunk_size: int = CHUNK_SIZE, follow_symlinks: bool = False) -> None:
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size <= 0:
            raise ValueError("chunk_size must be a positive integer.")
        self._chunk_size = chunk_size
        self._follow_symlinks = follow_symlinks

    @property
    def name(self) -> str:
        """Unique detector identifier."""
        return "signature"

    def analyze(
        self,
        file_meta: FileMetadata,
        rules: RuleSet,
        *,
        file_path: Path | None = None,
    ) -> list[DetectionFinding]:
        """Check file SHA-256 and bounded content against simulated threat indicators.

        Args:
            file_meta: File metadata containing the computed SHA-256 digest if available.
            rules: Validated rule set containing simulated hash and pattern indicators.
            file_path: Optional path on disk used for bounded read-only marker inspection.

        Returns:
            List of ``DetectionFinding`` instances labeled as simulated test indicators.

        Raises:
            FileReadError: If ``file_path`` is provided but cannot be safely inspected or read.
        """
        findings: list[DetectionFinding] = []
        findings.extend(self._match_hashes(file_meta, rules))

        if file_path is not None and rules.pattern_signatures:
            findings.extend(self._match_bounded_patterns(file_path, rules))

        return findings

    def _match_hashes(self, file_meta: FileMetadata, rules: RuleSet) -> list[DetectionFinding]:
        if file_meta.sha256 is None or not rules.hash_signatures:
            return []

        digest = file_meta.sha256.lower()
        findings: list[DetectionFinding] = []
        for rule in rules.hash_signatures:
            if digest == rule.sha256:
                findings.append(
                    DetectionFinding(
                        detector=self.name,
                        rule_id=rule.id,
                        severity=rule.severity,
                        message=(
                            f"Simulated test indicator matched via SHA-256 ({rule.id}: "
                            f"{rule.description}). Safe synthetic fixture indicator only."
                        ),
                        evidence={
                            "indicator_type": "simulated_sha256",
                            "matched_sha256": digest,
                            "simulated_only": "true",
                            "reason": rule.description,
                        },
                    )
                )
        return findings

    def _match_bounded_patterns(
        self,
        file_path: Path,
        rules: RuleSet,
    ) -> list[DetectionFinding]:
        if "\x00" in str(file_path):
            raise FileReadError("Signature scan file path contains an unsafe null byte.")
        path = Path(file_path)
        try:
            st = path.stat() if self._follow_symlinks else path.lstat()
        except (OSError, ValueError) as exc:
            safe_err = sanitize_text(str(exc))
            raise FileReadError(f"Unable to inspect file for signature scan: {safe_err}") from exc

        if not self._follow_symlinks and stat.S_ISLNK(st.st_mode):
            raise FileReadError("Refusing to scan symbolic link content.")
        if not stat.S_ISREG(st.st_mode):
            raise FileReadError("Refusing to scan non-regular file content.")

        encoded_patterns: list[tuple[PatternSignatureRule, bytes]] = [
            (rule, rule.pattern.encode("utf-8")) for rule in rules.pattern_signatures
        ]
        max_pattern_len = max(len(pat) for _, pat in encoded_patterns)
        overlap_len = max(0, max_pattern_len - 1)

        matched_ids: set[str] = set()
        findings: list[DetectionFinding] = []
        remaining = rules.max_file_scan_bytes
        tail = b""

        try:
            with path.open("rb") as handle:
                while remaining > 0 and len(matched_ids) < len(encoded_patterns):
                    to_read = min(self._chunk_size, remaining)
                    chunk = handle.read(to_read)
                    if not chunk:
                        break
                    remaining -= len(chunk)
                    window = tail + chunk

                    for rule, needle in encoded_patterns:
                        if rule.id not in matched_ids and needle in window:
                            matched_ids.add(rule.id)
                            findings.append(
                                DetectionFinding(
                                    detector=self.name,
                                    rule_id=rule.id,
                                    severity=rule.severity,
                                    message=(
                                        "Simulated test indicator matched via bounded content "
                                        f"marker ({rule.id}: {rule.description}). Safe synthetic "
                                        "fixture indicator only."
                                    ),
                                    evidence={
                                        "indicator_type": "simulated_content_marker",
                                        "matched_rule": rule.id,
                                        "scan_limit_bytes": str(rules.max_file_scan_bytes),
                                        "simulated_only": "true",
                                        "reason": rule.description,
                                    },
                                )
                            )

                    tail = window[-overlap_len:] if overlap_len > 0 else b""
        except OSError as exc:
            safe_err = sanitize_text(str(exc))
            raise FileReadError(
                f"Unable to read file for bounded signature scan: {safe_err}"
            ) from exc

        return findings
