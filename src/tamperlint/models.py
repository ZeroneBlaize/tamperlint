from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

    @property
    def rank(self) -> int:
        return {
            Severity.LOW: 1,
            Severity.MEDIUM: 2,
            Severity.HIGH: 3,
            Severity.CRITICAL: 4,
        }[self]

    @property
    def weight(self) -> int:
        return {
            Severity.LOW: 5,
            Severity.MEDIUM: 12,
            Severity.HIGH: 24,
            Severity.CRITICAL: 40,
        }[self]


@dataclass(frozen=True)
class DiffLine:
    line_no: int
    text: str


@dataclass
class FileDiff:
    path: str
    status: str  # "A", "M", "D", "R"
    before_text: str | None = None
    after_text: str | None = None
    added_lines: list[DiffLine] = field(default_factory=list)
    removed_lines: list[DiffLine] = field(default_factory=list)


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: Severity
    path: str
    line: int
    message: str
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, object]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity.value,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class AuditReport:
    target: str
    files_scanned: int
    findings: list[Finding] = field(default_factory=list)

    @property
    def risk_score(self) -> int:
        total = sum(f.severity.weight for f in self.findings)
        return min(100, total)

    @property
    def counts(self) -> dict[str, int]:
        out = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            out[f.severity.value] += 1
        return out

    @property
    def verdict(self) -> str:
        c = self.counts
        if c["critical"] > 0 or c["high"] > 0:
            return "BLOCK"
        if c["medium"] > 0 or c["low"] > 0:
            return "WARN"
        return "PASS"

    def exceeds(self, threshold: Severity | None) -> bool:
        if threshold is None:
            return False
        return any(f.severity.rank >= threshold.rank for f in self.findings)

    def to_dict(self) -> dict[str, object]:
        return {
            "tool": "tamperlint",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "verdict": self.verdict,
            "risk_score": self.risk_score,
            "counts": self.counts,
            "findings": [f.to_dict() for f in self.findings],
        }


def is_test_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    parts = norm.split("/")
    filename = parts[-1]
    if any(p in {"tests", "test", "__tests__", "spec", "specs", "e2e"} for p in parts[:-1]):
        return True
    if filename.startswith("test_") and filename.endswith(".py"):
        return True
    if filename.endswith(("_test.py", "_test.go", ".test.ts", ".test.tsx", ".test.js", ".test.jsx")):
        return True
    if filename.endswith((".spec.ts", ".spec.tsx", ".spec.js", ".spec.jsx")):
        return True
    return filename == "conftest.py"


def is_snapshot_path(path: str) -> bool:
    norm = path.replace("\\", "/").lower()
    parts = norm.split("/")
    filename = parts[-1]
    if "__snapshots__" in parts[:-1] or "snapshots" in parts[:-1]:
        return True
    return filename.endswith((".snap", ".snapshot", ".golden"))
