"""Rule configuration loader and strict validator."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from file_scanner.exceptions import ConfigError
from file_scanner.models import Severity, sanitize_text

_MAX_CONFIG_BYTES = 1_048_576  # 1 MiB safety cap for rule configuration files
_MAX_SCAN_BYTES_LIMIT = 104_857_600  # 100 MiB upper bound for bounded content scans
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_EXTENSION_BODY_RE = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
_ALLOWED_TOP_LEVEL_KEYS = frozenset(
    {
        "schema_version",
        "max_file_scan_bytes",
        "suspicious_extensions",
        "benign_document_extensions",
        "benign_compound_extensions",
        "simulated_signatures",
        "classification",
    }
)


@dataclass(frozen=True, slots=True)
class HashSignatureRule:
    """Simulated SHA-256 threat indicator rule."""

    id: str
    sha256: str
    description: str
    severity: Severity


@dataclass(frozen=True, slots=True)
class PatternSignatureRule:
    """Harmless synthetic text/marker signature rule."""

    id: str
    pattern: str
    description: str
    severity: Severity


@dataclass(frozen=True, slots=True)
class RuleSet:
    """Validated and normalized detection rule configuration."""

    schema_version: str
    max_file_scan_bytes: int
    high_risk_extensions: frozenset[str]
    medium_risk_extensions: frozenset[str]
    benign_document_extensions: frozenset[str]
    benign_compound_extensions: frozenset[str]
    hash_signatures: tuple[HashSignatureRule, ...]
    pattern_signatures: tuple[PatternSignatureRule, ...]
    double_extension_severity: Severity
    high_risk_extension_severity: Severity
    medium_risk_extension_severity: Severity
    multi_finding_escalation: bool


def default_rules_path() -> Path:
    """Return the path to the bundled default rules JSON file."""
    repo_candidate = Path(__file__).resolve().parents[2] / "config" / "default_rules.json"
    if repo_candidate.is_file():
        return repo_candidate
    return Path(__file__).resolve().parent / "default_rules.json"


def _require_dict(value: object, field_name: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ConfigError(f"Field '{field_name}' must be a JSON object.")
    return value


def _require_non_empty_str(value: object, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ConfigError(f"Field '{field_name}' must be a non-empty string.")
    if "\x00" in value:
        raise ConfigError(f"Field '{field_name}' contains an unsafe null byte.")
    return value.strip()


def _require_positive_int(value: object, field_name: str, upper_bound: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"Field '{field_name}' must be an integer.")
    if value <= 0 or value > upper_bound:
        raise ConfigError(
            f"Field '{field_name}' must be between 1 and {upper_bound} (got {value})."
        )
    return value


def _require_bool(value: object, field_name: str) -> bool:
    if not isinstance(value, bool):
        raise ConfigError(f"Field '{field_name}' must be a boolean.")
    return value


def _parse_severity(value: object, field_name: str) -> Severity:
    raw = _require_non_empty_str(value, field_name)
    try:
        return Severity.from_str(raw)
    except ValueError as exc:
        raise ConfigError(f"Invalid severity in '{field_name}': {exc}") from exc


def _normalize_extension(value: object, field_name: str) -> str:
    raw = _require_non_empty_str(value, field_name).lower()
    if any(sep in raw for sep in ("/", "\\", " ")):
        raise ConfigError(
            f"Extension '{raw}' in '{field_name}' contains unsafe whitespace or path separators."
        )
    if ".." in raw:
        raise ConfigError(f"Extension '{raw}' in '{field_name}' cannot contain '..'.")

    normalized = raw if raw.startswith(".") else f".{raw}"
    body = normalized[1:]
    if not body or not _EXTENSION_BODY_RE.fullmatch(body):
        raise ConfigError(f"Extension '{value}' in '{field_name}' is invalid after normalization.")
    return normalized


def _normalize_extension_set(value: object, field_name: str) -> frozenset[str]:
    if not isinstance(value, list):
        raise ConfigError(f"Field '{field_name}' must be a list of extension strings.")
    return frozenset(
        _normalize_extension(item, f"{field_name}[{idx}]") for idx, item in enumerate(value)
    )


def _normalize_sha256(value: object, field_name: str) -> str:
    raw = _require_non_empty_str(value, field_name).lower()
    if not _SHA256_HEX_RE.fullmatch(raw):
        raise ConfigError(
            f"Field '{field_name}' must be a valid 64-character hexadecimal SHA-256 digest."
        )
    return raw


def _parse_hash_signatures(raw_items: object) -> tuple[HashSignatureRule, ...]:
    if not isinstance(raw_items, list):
        raise ConfigError("Field 'simulated_signatures.hashes' must be a list.")
    rules: list[HashSignatureRule] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_items):
        prefix = f"simulated_signatures.hashes[{idx}]"
        entry = _require_dict(item, prefix)
        rule_id = _require_non_empty_str(entry.get("id"), f"{prefix}.id")
        if rule_id in seen_ids:
            raise ConfigError(f"Duplicate signature id '{rule_id}' in '{prefix}.id'.")
        seen_ids.add(rule_id)
        sha256 = _normalize_sha256(entry.get("sha256"), f"{prefix}.sha256")
        description = _require_non_empty_str(entry.get("description"), f"{prefix}.description")
        severity = _parse_severity(entry.get("severity"), f"{prefix}.severity")
        rules.append(
            HashSignatureRule(
                id=rule_id,
                sha256=sha256,
                description=description,
                severity=severity,
            )
        )
    return tuple(rules)


def _parse_pattern_signatures(raw_items: object) -> tuple[PatternSignatureRule, ...]:
    if not isinstance(raw_items, list):
        raise ConfigError("Field 'simulated_signatures.patterns' must be a list.")
    rules: list[PatternSignatureRule] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_items):
        prefix = f"simulated_signatures.patterns[{idx}]"
        entry = _require_dict(item, prefix)
        rule_id = _require_non_empty_str(entry.get("id"), f"{prefix}.id")
        if rule_id in seen_ids:
            raise ConfigError(f"Duplicate signature id '{rule_id}' in '{prefix}.id'.")
        seen_ids.add(rule_id)
        pattern = _require_non_empty_str(entry.get("pattern"), f"{prefix}.pattern")
        if len(pattern) > 512:
            raise ConfigError(f"Pattern in '{prefix}.pattern' exceeds 512 characters.")
        description = _require_non_empty_str(entry.get("description"), f"{prefix}.description")
        severity = _parse_severity(entry.get("severity"), f"{prefix}.severity")
        rules.append(
            PatternSignatureRule(
                id=rule_id,
                pattern=pattern,
                description=description,
                severity=severity,
            )
        )
    return tuple(rules)


def parse_rules(raw_data: object) -> RuleSet:
    """Validate and normalize a decoded JSON rule configuration object.

    Args:
        raw_data: Decoded JSON object representing a scanner rule configuration.

    Returns:
        A validated and normalized ``RuleSet`` instance.

    Raises:
        ConfigError: If any required field is missing, malformed, or unsafe.
    """
    root = _require_dict(raw_data, "root")
    unknown_keys = set(root.keys()) - _ALLOWED_TOP_LEVEL_KEYS
    if unknown_keys:
        joined = ", ".join(sorted(unknown_keys))
        raise ConfigError(f"Unexpected configuration field(s): {joined}.")

    missing_keys = _ALLOWED_TOP_LEVEL_KEYS - set(root.keys())
    if missing_keys:
        joined = ", ".join(sorted(missing_keys))
        raise ConfigError(f"Missing required configuration field(s): {joined}.")

    schema_version = _require_non_empty_str(root["schema_version"], "schema_version")
    max_file_scan_bytes = _require_positive_int(
        root["max_file_scan_bytes"], "max_file_scan_bytes", _MAX_SCAN_BYTES_LIMIT
    )

    suspicious = _require_dict(root["suspicious_extensions"], "suspicious_extensions")
    if set(suspicious.keys()) != {"high_risk", "medium_risk"}:
        raise ConfigError(
            "Field 'suspicious_extensions' must contain exactly 'high_risk' and 'medium_risk'."
        )
    high_risk_ext = _normalize_extension_set(
        suspicious["high_risk"], "suspicious_extensions.high_risk"
    )
    medium_risk_ext = _normalize_extension_set(
        suspicious["medium_risk"], "suspicious_extensions.medium_risk"
    )
    overlap = high_risk_ext & medium_risk_ext
    if overlap:
        joined = ", ".join(sorted(overlap))
        raise ConfigError(f"Extensions cannot appear in both high_risk and medium_risk: {joined}.")

    benign_doc_ext = _normalize_extension_set(
        root["benign_document_extensions"], "benign_document_extensions"
    )
    benign_compound_ext = _normalize_extension_set(
        root["benign_compound_extensions"], "benign_compound_extensions"
    )

    signatures = _require_dict(root["simulated_signatures"], "simulated_signatures")
    if set(signatures.keys()) != {"hashes", "patterns"}:
        raise ConfigError(
            "Field 'simulated_signatures' must contain exactly 'hashes' and 'patterns'."
        )
    hash_signatures = _parse_hash_signatures(signatures["hashes"])
    pattern_signatures = _parse_pattern_signatures(signatures["patterns"])

    classification = _require_dict(root["classification"], "classification")
    expected_class_keys = {
        "double_extension_severity",
        "high_risk_extension_severity",
        "medium_risk_extension_severity",
        "multi_finding_escalation",
    }
    if set(classification.keys()) != expected_class_keys:
        raise ConfigError(
            "Field 'classification' must contain keys: "
            + ", ".join(sorted(expected_class_keys))
            + "."
        )

    return RuleSet(
        schema_version=schema_version,
        max_file_scan_bytes=max_file_scan_bytes,
        high_risk_extensions=high_risk_ext,
        medium_risk_extensions=medium_risk_ext,
        benign_document_extensions=benign_doc_ext,
        benign_compound_extensions=benign_compound_ext,
        hash_signatures=hash_signatures,
        pattern_signatures=pattern_signatures,
        double_extension_severity=_parse_severity(
            classification["double_extension_severity"],
            "classification.double_extension_severity",
        ),
        high_risk_extension_severity=_parse_severity(
            classification["high_risk_extension_severity"],
            "classification.high_risk_extension_severity",
        ),
        medium_risk_extension_severity=_parse_severity(
            classification["medium_risk_extension_severity"],
            "classification.medium_risk_extension_severity",
        ),
        multi_finding_escalation=_require_bool(
            classification["multi_finding_escalation"],
            "classification.multi_finding_escalation",
        ),
    )


def load_rules(config_path: Path | str | None = None) -> RuleSet:
    """Load, parse, and validate detection rules from a JSON file.

    Uses ``json.loads`` exclusively; never evaluates or unpickles untrusted content.

    Args:
        config_path: Optional path to a JSON rules file. Defaults to ``config/default_rules.json``.

    Returns:
        Validated ``RuleSet`` instance.

    Raises:
        ConfigError: If the file cannot be found, read, decoded, or validated.
    """
    if config_path is not None and "\x00" in str(config_path):
        raise ConfigError("Configuration path contains an unsafe null byte.")

    path = default_rules_path() if config_path is None else Path(config_path)
    safe_path = sanitize_text(str(path))

    try:
        exists = path.exists()
        is_file = path.is_file()
    except (OSError, ValueError) as exc:
        raise ConfigError(f"Unable to inspect configuration path '{safe_path}': {exc}") from exc

    if not exists:
        raise ConfigError(f"Configuration file not found: {safe_path}")
    if not is_file:
        raise ConfigError(f"Configuration path is not a regular file: {safe_path}")

    try:
        file_size = path.stat().st_size
    except OSError as exc:
        raise ConfigError(f"Unable to inspect configuration file '{safe_path}': {exc}") from exc

    if file_size > _MAX_CONFIG_BYTES:
        raise ConfigError(
            f"Configuration file '{safe_path}' exceeds maximum allowed size "
            f"({_MAX_CONFIG_BYTES} bytes)."
        )

    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ConfigError(f"Unable to read configuration file '{safe_path}': {exc}") from exc

    try:
        decoded = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ConfigError(f"Invalid JSON in configuration file '{safe_path}': {exc}") from exc

    return parse_rules(decoded)
