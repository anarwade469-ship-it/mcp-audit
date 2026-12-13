"""Deterministic weighted risk scoring and grading engine."""

from __future__ import annotations

from typing import Iterable

from mcp_audit.models import Finding, Severity

SEVERITY_WEIGHTS: dict[Severity, int] = {
    Severity.CRITICAL: 25,
    Severity.HIGH: 15,
    Severity.MEDIUM: 7,
    Severity.LOW: 3,
}

GRADE_THRESHOLDS: list[tuple[int, str]] = [
    (98, "A+"),
    (90, "A"),
    (80, "B"),
    (70, "C"),
    (55, "D"),
    (0, "F"),
]


def score_to_grade(score: int) -> str:
    """Map a numeric score (0-100) to an executive letter grade (A+ to F)."""
    clamped = max(0, min(100, int(score)))
    for threshold, grade in GRADE_THRESHOLDS:
        if clamped >= threshold:
            return grade
    return "F"


def calculate_score(findings: Iterable[Finding]) -> tuple[int, str]:
    """Compute a 0-100 security score and letter grade from findings.

    Scoring starts at 100 and deducts severity weights down to a floor of 0.
    """
    deduction = 0
    for finding in findings:
        sev = (
            finding.severity
            if isinstance(finding.severity, Severity)
            else Severity(str(finding.severity).upper())
        )
        deduction += SEVERITY_WEIGHTS[sev]

    score = max(0, min(100, 100 - deduction))
    return score, score_to_grade(score)
