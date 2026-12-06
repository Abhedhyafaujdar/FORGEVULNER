from __future__ import annotations

from pydantic import BaseModel, Field

from scanner.models import Finding, Severity

_SEVERITY_DEFAULTS: dict[Severity, tuple[float, str, str]] = {
    Severity.CRITICAL: (
        9.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        "Severe risk of unauthorized data access or system compromise.",
    ),
    Severity.HIGH: (
        7.5,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        "High risk of sensitive data exposure, credential interception, or injection.",
    ),
    Severity.MEDIUM: (
        5.3,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
        "Moderate risk that weakens defense-in-depth or aids further attacks.",
    ),
    Severity.LOW: (
        3.1,
        "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
        "Low-impact hardening gap with limited standalone exploitability.",
    ),
    Severity.INFORMATIONAL: (
        0.0,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        "Informational observation useful for attack-surface awareness.",
    ),
}


class EnrichedFinding(Finding):
    """Finding enriched with CVSS metadata and business impact."""

    business_impact: str = ""


class RiskSummary(BaseModel):
    """Aggregated risk posture across all findings in a scan."""

    total_findings: int
    overall_rating: str
    severity_counts: dict[str, int] = Field(default_factory=dict)
    max_cvss_score: float = 0.0
    findings: list[EnrichedFinding] = Field(default_factory=list)


def assess_risk(findings: list[Finding]) -> RiskSummary:
    """Assign CVSS scores, business impact, and overall risk rating to findings."""
    counts: dict[str, int] = {s.value: 0 for s in Severity}
    enriched: list[EnrichedFinding] = []
    max_score = 0.0

    for item in findings:
        counts[item.severity.value] += 1
        default_score, default_vec, impact = _SEVERITY_DEFAULTS[item.severity]
        score = item.cvss_score if item.cvss_score is not None else default_score
        vector = item.cvss_vector or default_vec
        max_score = max(max_score, score)

        enriched.append(
            EnrichedFinding(
                **item.model_dump(exclude={"cvss_score", "cvss_vector"}),
                cvss_score=score,
                cvss_vector=vector,
                business_impact=impact,
            )
        )

    if counts["critical"] > 0:
        overall = "Critical"
    elif counts["high"] > 0:
        overall = "High"
    elif counts["medium"] > 0:
        overall = "Medium"
    elif counts["low"] > 0:
        overall = "Low"
    else:
        overall = "Informational"

    return RiskSummary(
        total_findings=len(enriched),
        overall_rating=overall,
        severity_counts=counts,
        max_cvss_score=max_score,
        findings=enriched,
    )
