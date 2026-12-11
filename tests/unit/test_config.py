"""Unit tests for rule configuration loading, normalization, and validation."""

from pathlib import Path

import pytest

from file_scanner.config import default_rules_path, load_rules, parse_rules
from file_scanner.exceptions import ConfigError
from file_scanner.models import Severity


def _minimal_valid_config() -> dict[str, object]:
    return {
        "schema_version": "1.0",
        "max_file_scan_bytes": 2048,
        "suspicious_extensions": {
            "high_risk": ["EXE", " .Ps1 "],
            "medium_risk": [".zip"],
        },
        "benign_document_extensions": ["PDF", ".txt"],
        "benign_compound_extensions": [".tar.gz"],
        "simulated_signatures": {
            "hashes": [
                {
                    "id": "SIM-1",
                    "sha256": "A" * 64,
                    "description": "Test hash rule",
                    "severity": "critical",
                }
            ],
            "patterns": [
                {
                    "id": "PAT-1",
                    "pattern": "SAFE-TEST-MARKER",
                    "description": "Test pattern rule",
                    "severity": "HIGH",
                }
            ],
        },
        "classification": {
            "double_extension_severity": "HIGH",
            "high_risk_extension_severity": "MEDIUM",
            "medium_risk_extension_severity": "LOW",
            "multi_finding_escalation": True,
        },
    }


def test_load_default_rules_succeeds() -> None:
    ruleset = load_rules()
    assert ruleset.schema_version == "1.0"
    assert ".exe" in ruleset.high_risk_extensions
    assert ".zip" in ruleset.medium_risk_extensions
    assert ".tar.gz" in ruleset.benign_compound_extensions
    assert len(ruleset.hash_signatures) >= 1
    assert default_rules_path().exists()


def test_parse_rules_normalizes_extensions_hashes_and_severities() -> None:
    ruleset = parse_rules(_minimal_valid_config())
    assert ruleset.high_risk_extensions == frozenset({".exe", ".ps1"})
    assert ruleset.benign_document_extensions == frozenset({".pdf", ".txt"})
    assert ruleset.hash_signatures[0].sha256 == "a" * 64
    assert ruleset.hash_signatures[0].severity is Severity.CRITICAL
    assert ruleset.pattern_signatures[0].severity is Severity.HIGH


def test_load_rules_missing_file_raises_config_error(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.json"
    with pytest.raises(ConfigError, match="not found"):
        load_rules(missing)


def test_load_rules_invalid_json_raises_config_error(tmp_path: Path) -> None:
    bad_file = tmp_path / "broken.json"
    bad_file.write_text("{ invalid json ", encoding="utf-8")
    with pytest.raises(ConfigError, match="Invalid JSON"):
        load_rules(bad_file)


def test_parse_rules_rejects_invalid_types_and_missing_fields() -> None:
    with pytest.raises(ConfigError, match="JSON object"):
        parse_rules(["not", "a", "dict"])

    cfg = _minimal_valid_config()
    cfg["max_file_scan_bytes"] = True  # bool must not pass int check
    with pytest.raises(ConfigError, match="max_file_scan_bytes"):
        parse_rules(cfg)

    cfg_missing = _minimal_valid_config()
    del cfg_missing["classification"]
    with pytest.raises(ConfigError, match="Missing required"):
        parse_rules(cfg_missing)


def test_parse_rules_rejects_unsafe_extensions_and_bad_hashes() -> None:
    cfg_unsafe_ext = _minimal_valid_config()
    cfg_unsafe_ext["suspicious_extensions"] = {
        "high_risk": ["../evil.exe"],
        "medium_risk": [".zip"],
    }
    with pytest.raises(ConfigError, match="unsafe"):
        parse_rules(cfg_unsafe_ext)

    cfg_overlap = _minimal_valid_config()
    cfg_overlap["suspicious_extensions"] = {
        "high_risk": [".exe"],
        "medium_risk": ["EXE"],
    }
    with pytest.raises(ConfigError, match="both high_risk and medium_risk"):
        parse_rules(cfg_overlap)

    cfg_bad_hash = _minimal_valid_config()
    cfg_bad_hash["simulated_signatures"] = {
        "hashes": [
            {
                "id": "BAD-HASH",
                "sha256": "xyz123",
                "description": "Invalid digest",
                "severity": "CRITICAL",
            }
        ],
        "patterns": [],
    }
    with pytest.raises(ConfigError, match="64-character"):
        parse_rules(cfg_bad_hash)
