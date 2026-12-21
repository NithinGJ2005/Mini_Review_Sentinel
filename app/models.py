from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class LLMStatus(str, Enum):
    COMPLETED = "COMPLETED"
    DISABLED = "DISABLED"
    TIMED_OUT = "TIMED_OUT"
    ERROR = "ERROR"


class Decision(str, Enum):
    APPROVED = "APPROVED"
    APPROVED_WITH_WARNINGS = "APPROVED_WITH_WARNINGS"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    DEGRADED_REVIEW_REQUIRED = "DEGRADED_REVIEW_REQUIRED"
    REJECTED = "REJECTED"


@dataclass(frozen=True)
class Finding:
    file: str
    line: int
    finding: str
    severity: Severity
    evidence: str
    recommendation: str
    source: str
    confidence: float = 0.95
    decision: str | None = None
    tier: int = 1
    is_test_path: bool = False
    entropy: float = 0.0
    rule_id: str = ""
    evidence_snippet: str = ""

    def as_dict(self) -> dict[str, Any]:
        finding_decision = self.decision
        if not finding_decision:
            if (
                self.severity == Severity.HIGH
                and self.source.startswith("deterministic")
                and ((self.tier == 1 and self.confidence >= 0.85) or (self.tier == 2 and not self.is_test_path and self.confidence >= 0.75))
            ):
                finding_decision = "REJECTED"
            elif self.severity == Severity.LOW:
                finding_decision = "APPROVED_WITH_WARNINGS"
            else:
                finding_decision = "REVIEW_REQUIRED"
        return {
            "file": self.file,
            "line": self.line,
            "finding": self.finding,
            "severity": self.severity.value,
            "evidence": self.evidence,
            "recommendation": self.recommendation,
            "decision": finding_decision,
            "source": self.source,
            "confidence": round(self.confidence, 3),
            "tier": self.tier,
            "is_test_path": self.is_test_path,
            "entropy": round(self.entropy, 3),
            "rule_id": self.rule_id,
        }


@dataclass
class LLMReview:
    risk: Severity = Severity.LOW
    findings: list[Finding] = field(default_factory=list)
    needs_context: bool = False
    context_questions: list[str] = field(default_factory=list)
    summary: str = ""
    raw: str = ""


@dataclass
class ReviewResult:
    decision: Decision
    findings: list[Finding]
    static_risk: Severity
    llm_risk: Severity
    llm_available: bool
    iterations: int
    review_id: str
    cached: bool = False
    notes: list[str] = field(default_factory=list)
    llm_status: LLMStatus = LLMStatus.COMPLETED
    llm_error: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "review_id": self.review_id,
            "cached": self.cached,
            "decision": self.decision.value,
            "static_risk": self.static_risk.value,
            "llm_risk": self.llm_risk.value,
            "llm_available": self.llm_available,
            "llm_status": self.llm_status.value,
            "llm_error": self.llm_error,
            "iterations": self.iterations,
            "findings": [f.as_dict() for f in self.findings],
            "notes": self.notes,
        }
