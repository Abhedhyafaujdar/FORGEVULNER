from __future__ import annotations

import re
from urllib.parse import urlparse

from bs4 import BeautifulSoup

from scanner.models import Confidence, Finding, Severity

_IDOR_PATH_PATTERN = re.compile(r"/(?:users|orders|accounts|invoices|profile)/\d+(?:/|$)", re.I)


def check_auth_and_access_indicators(url: str, body: str, content_type: str = "") -> list[Finding]:
    """Identify cleartext login forms and predictable IDOR-prone URL patterns."""
    findings: list[Finding] = []
    parsed = urlparse(url)

    if _IDOR_PATH_PATTERN.search(parsed.path):
        findings.append(
            Finding(
                module="vulnerabilities",
                category="Insecure Direct Object Reference (IDOR)",
                title="Predictable Numeric Resource Identifier in URL",
                severity=Severity.MEDIUM,
                confidence=Confidence.TENTATIVE,
                requires_manual_validation=True,
                evidence=f"URL path '{parsed.path}' uses a sequential/numeric object ID.",
                remediation=(
                    "Enforce server-side object-level authorization checks on every request "
                    "and prefer opaque UUIDs where appropriate."
                ),
            )
        )

    if parsed.scheme == "http" and ("html" in content_type.lower() or "<form" in body.lower()):
        soup = BeautifulSoup(body, "html.parser")
        if soup.find("input", attrs={"type": lambda v: v and v.lower() == "password"}):
            findings.append(
                Finding(
                    module="vulnerabilities",
                    category="Authentication Weakness",
                    title="Password Input Served Over Cleartext HTTP",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    requires_manual_validation=False,
                    evidence=f"Password input field detected over unencrypted HTTP at {url}.",
                    remediation="Serve all authentication forms exclusively over HTTPS.",
                )
            )

    return findings
