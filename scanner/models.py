from enum import StrEnum

from pydantic import BaseModel, Field


class Severity(StrEnum):
    """Standardized vulnerability severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class Confidence(StrEnum):
    """Confidence level of an automated security finding."""

    CONFIRMED = "confirmed"
    NEEDS_MANUAL_VALIDATION = "needs_manual_validation"
    TENTATIVE = "tentative"


class Finding(BaseModel):
    """Canonical finding emitted by all FORGEVULNER scanner modules."""

    module: str
    category: str
    title: str
    severity: Severity
    confidence: Confidence = Confidence.CONFIRMED
    requires_manual_validation: bool = False
    evidence: str
    remediation: str
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    cvss_vector: str | None = None
