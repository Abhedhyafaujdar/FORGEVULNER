from __future__ import annotations

import re

from scanner.models import Confidence, Finding, Severity

_DEBUG_PATTERNS: list[tuple[str, re.Pattern[str], Severity]] = [
    (
        "Python/Framework Stack Trace Exposed",
        re.compile(r"Traceback \(most recent call last\)|werkzeug\.debug", re.IGNORECASE),
        Severity.MEDIUM,
    ),
    (
        "Directory Listing Enabled",
        re.compile(r"<title>Index of /", re.IGNORECASE),
        Severity.LOW,
    ),
    (
        "Potential Hardcoded Secret or Key Pattern",
        re.compile(r"(?:AWS_SECRET_ACCESS_KEY|PRIVATE KEY-----)", re.IGNORECASE),
        Severity.HIGH,
    ),
]


def run_passive_content_checks(url: str, body: str) -> list[Finding]:
    """Inspect HTTP response body for debug traces, directory listings, and sensitive leaks."""
    findings: list[Finding] = []
    for title, pattern, severity in _DEBUG_PATTERNS:
        match = pattern.search(body)
        if match:
            findings.append(
                Finding(
                    module="vulnerabilities",
                    category="Sensitive Information Exposure",
                    title=title,
                    severity=severity,
                    confidence=Confidence.NEEDS_MANUAL_VALIDATION,
                    requires_manual_validation=True,
                    evidence=f"Matched pattern '{match.group(0)}' at {url}.",
                    remediation=(
                        "Disable debug mode in production, suppress detailed stack traces, "
                        "and remove sensitive files or directory indexes from web roots."
                    ),
                )
            )
    return findings
