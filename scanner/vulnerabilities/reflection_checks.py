from __future__ import annotations

import uuid
from urllib.parse import parse_qs, urlencode, urlparse, urlunparse

from scanner.http_client import SafeHttpClient
from scanner.models import Confidence, Finding, Severity


def check_benign_reflection(
    url: str,
    http_client: SafeHttpClient,
    explicit_authorization: bool = False,
) -> list[Finding]:
    """Probe query parameters with a benign random canary to detect unencoded HTML reflection."""
    parsed = urlparse(url)
    params = parse_qs(parsed.query, keep_blank_values=True)
    if not params:
        return []

    canary = f"fvprobe_{uuid.uuid4().hex[:10]}"
    findings: list[Finding] = []

    for param_name in params:
        mutated = {k: list(v) for k, v in params.items()}
        mutated[param_name] = [canary]
        new_query = urlencode(mutated, doseq=True)
        probe_url = urlunparse(parsed._replace(query=new_query))

        try:
            resp, _ = http_client.get(probe_url, explicit_authorization=explicit_authorization)
        except Exception:
            continue

        content_type = resp.headers.get("Content-Type", "").lower()
        if "html" in content_type and canary in resp.text:
            findings.append(
                Finding(
                    module="vulnerabilities",
                    category="Reflected XSS (Potential)",
                    title=f"Unencoded Parameter Reflection in '{param_name}'",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.NEEDS_MANUAL_VALIDATION,
                    requires_manual_validation=True,
                    evidence=(
                        f"Benign canary '{canary}' supplied in query parameter '{param_name}' "
                        f"was reflected in an HTML response at {probe_url}."
                    ),
                    remediation=(
                        "Apply context-aware HTML/attribute/JS output encoding to all "
                        "user-controlled parameters and enforce a strict Content-Security-Policy."
                    ),
                )
            )

    return findings
