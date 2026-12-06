from __future__ import annotations

from pydantic import BaseModel

from scanner.models import Confidence, Finding, Severity


class SecurityHeaderStatus(BaseModel):
    """Evaluation status of a single HTTP security header."""

    header: str
    present: bool
    value: str | None = None
    status: str  # "pass", "warn", "missing"


def analyze_security_headers(
    headers: dict[str, str],
    scheme: str = "http",
) -> tuple[list[SecurityHeaderStatus], list[Finding]]:
    """Evaluate presence and baseline strength of key HTTP security headers."""
    normalized = {k.lower(): v for k, v in headers.items()}
    statuses: list[SecurityHeaderStatus] = []
    findings: list[Finding] = []

    checks = [
        (
            "Content-Security-Policy",
            Severity.MEDIUM,
            "Define a restrictive Content-Security-Policy to mitigate XSS and data injection.",
        ),
        (
            "X-Frame-Options",
            Severity.LOW,
            (
                "Set X-Frame-Options to DENY or SAMEORIGIN (or use CSP frame-ancestors) "
                "to prevent clickjacking."
            ),
        ),
        (
            "X-Content-Type-Options",
            Severity.LOW,
            "Set X-Content-Type-Options: nosniff to prevent MIME-type sniffing.",
        ),
        (
            "Referrer-Policy",
            Severity.INFORMATIONAL,
            (
                "Set Referrer-Policy (e.g., strict-origin-when-cross-origin) "
                "to limit referrer leakage."
            ),
        ),
    ]

    for header_name, severity, remediation in checks:
        value = normalized.get(header_name.lower())
        if value:
            statuses.append(
                SecurityHeaderStatus(header=header_name, present=True, value=value, status="pass")
            )
        else:
            statuses.append(
                SecurityHeaderStatus(header=header_name, present=False, status="missing")
            )
            findings.append(
                Finding(
                    module="http_security",
                    category="Security Misconfiguration",
                    title=f"Missing {header_name} Header",
                    severity=severity,
                    confidence=Confidence.CONFIRMED,
                    evidence=f"Response did not include the '{header_name}' header.",
                    remediation=remediation,
                )
            )

    # HSTS is only enforced by browsers over HTTPS
    hsts_value = normalized.get("strict-transport-security")
    if hsts_value:
        statuses.append(
            SecurityHeaderStatus(
                header="Strict-Transport-Security",
                present=True,
                value=hsts_value,
                status="pass",
            )
        )
    else:
        statuses.append(
            SecurityHeaderStatus(
                header="Strict-Transport-Security",
                present=False,
                status="missing",
            )
        )
        if scheme == "https":
            findings.append(
                Finding(
                    module="http_security",
                    category="Security Misconfiguration",
                    title="Missing Strict-Transport-Security (HSTS) Header",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    evidence="HTTPS response did not include Strict-Transport-Security.",
                    remediation=(
                        "Set Strict-Transport-Security: max-age=31536000; includeSubDomains."
                    ),
                )
            )

    return statuses, findings
