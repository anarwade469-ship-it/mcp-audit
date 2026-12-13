"""Core data models for mcp-audit findings and audit reports."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Normalized finding severity levels ordered from highest to lowest impact."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        """Numeric sort rank (lower value means higher severity)."""
        return {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
        }[self]


@dataclass(slots=True)
class Finding:
    """Represents a single deterministic security finding detected by a scanner."""

    rule_id: str
    title: str
    category: str
    severity: Severity | str
    file_path: str
    line_number: int
    code_snippet: str
    explanation: str
    vulnerable_example: str
    fixed_example: str

    def __post_init__(self) -> None:
        if isinstance(self.severity, str):
            self.severity = Severity(self.severity.upper())

    @property
    def severity_label(self) -> str:
        """Return uppercase string representation of severity."""
        return self.severity.value if isinstance(self.severity, Severity) else str(self.severity)

    def to_dict(self) -> dict[str, Any]:
        """Serialize the finding to a JSON-compatible dictionary."""
        data = asdict(self)
        data["severity"] = self.severity_label
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Finding:
        """Reconstruct a Finding instance from a dictionary."""
        return cls(
            rule_id=str(data["rule_id"]),
            title=str(data["title"]),
            category=str(data["category"]),
            severity=Severity(str(data["severity"]).upper()),
            file_path=str(data["file_path"]),
            line_number=int(data["line_number"]),
            code_snippet=str(data.get("code_snippet", "")),
            explanation=str(data.get("explanation", "")),
            vulnerable_example=str(data.get("vulnerable_example", "")),
            fixed_example=str(data.get("fixed_example", "")),
        )


@dataclass(slots=True)
class AuditReport:
    """Aggregated security scan output and risk grade for a target."""

    target: str
    score: int
    grade: str
    scan_duration_ms: float
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        """Count findings grouped by each severity level."""
        counts = {level.value: 0 for level in Severity}
        for finding in self.findings:
            counts[finding.severity_label] = counts.get(finding.severity_label, 0) + 1
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Serialize the complete report to a JSON-compatible dictionary."""
        return {
            "target": self.target,
            "score": self.score,
            "grade": self.grade,
            "scan_duration_ms": round(self.scan_duration_ms, 2),
            "files_scanned": self.files_scanned,
            "severity_counts": self.severity_counts,
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AuditReport:
        """Reconstruct an AuditReport instance from a serialized payload."""
        raw_findings = data.get("findings", [])
        return cls(
            target=str(data.get("target", "Unknown Target")),
            score=int(data.get("score", 0)),
            grade=str(data.get("grade", "F")),
            scan_duration_ms=float(data.get("scan_duration_ms", 0.0)),
            files_scanned=int(data.get("files_scanned", 0)),
            findings=[Finding.from_dict(item) for item in raw_findings],
        )
