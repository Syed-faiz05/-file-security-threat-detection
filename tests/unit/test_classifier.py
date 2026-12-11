"""Unit tests for deterministic risk classification and severity aggregation."""

from file_scanner.classifier import classify_findings, summarize_severity_counts
from file_scanner.models import DetectionFinding, Severity


def _finding(severity: Severity, rule_id: str = "RULE-1") -> DetectionFinding:
    return DetectionFinding(
        detector="test",
        rule_id=rule_id,
        severity=severity,
        message=f"Finding at {severity.value}",
    )


def test_classify_findings_empty_returns_none() -> None:
    assert classify_findings([]) is None


def test_classify_findings_single_finding_precedence() -> None:
    assert classify_findings([_finding(Severity.LOW)]) is Severity.LOW
    assert classify_findings([_finding(Severity.MEDIUM)]) is Severity.MEDIUM
    assert classify_findings([_finding(Severity.HIGH)]) is Severity.HIGH
    assert classify_findings([_finding(Severity.CRITICAL)]) is Severity.CRITICAL


def test_classify_findings_multiple_findings_with_and_without_escalation() -> None:
    mixed_med_low = [_finding(Severity.LOW, "R1"), _finding(Severity.MEDIUM, "R2")]
    assert classify_findings(mixed_med_low, multi_finding_escalation=False) is Severity.MEDIUM
    assert classify_findings(mixed_med_low, multi_finding_escalation=True) is Severity.HIGH

    two_lows = [_finding(Severity.LOW, "R1"), _finding(Severity.LOW, "R2")]
    assert classify_findings(two_lows, multi_finding_escalation=False) is Severity.LOW
    assert classify_findings(two_lows, multi_finding_escalation=True) is Severity.MEDIUM

    high_and_med = [_finding(Severity.MEDIUM, "R1"), _finding(Severity.HIGH, "R2")]
    assert classify_findings(high_and_med, multi_finding_escalation=True) is Severity.HIGH

    two_highs = [_finding(Severity.HIGH, "R1"), _finding(Severity.HIGH, "R2")]
    assert classify_findings(two_highs, multi_finding_escalation=True) is Severity.CRITICAL

    with_critical = [_finding(Severity.LOW, "R1"), _finding(Severity.CRITICAL, "R2")]
    assert classify_findings(with_critical, multi_finding_escalation=False) is Severity.CRITICAL
    assert classify_findings(with_critical, multi_finding_escalation=True) is Severity.CRITICAL


def test_summarize_severity_counts_includes_all_levels() -> None:
    counts = summarize_severity_counts(
        {
            "a.zip": Severity.LOW,
            "b.exe": Severity.MEDIUM,
            "c.ps1": Severity.MEDIUM,
            "d.pdf.exe": Severity.HIGH,
            "e.txt": Severity.CRITICAL,
        }
    )
    assert counts == {
        Severity.LOW: 1,
        Severity.MEDIUM: 2,
        Severity.HIGH: 1,
        Severity.CRITICAL: 1,
    }
