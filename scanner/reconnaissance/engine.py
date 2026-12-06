from __future__ import annotations

from pydantic import BaseModel, Field

from backend.app.core.authorization import TargetAuthorizer
from scanner.http_client import SafeHttpClient
from scanner.models import Confidence, Finding, Severity
from scanner.reconnaissance.dns_analyzer import DnsAnalysisResult, analyze_dns
from scanner.reconnaissance.tech_fingerprint import (
    TechFingerprintResult,
    fingerprint_http_response,
)


class ReconResult(BaseModel):
    """Aggregated Module A reconnaissance output."""

    target_url: str
    hostname: str
    resolved_ips: list[str] = Field(default_factory=list)
    redirect_chain: list[str] = Field(default_factory=list)
    http_status: int
    dns: DnsAnalysisResult
    fingerprint: TechFingerprintResult
    findings: list[Finding] = Field(default_factory=list)


class ReconEngine:
    """Coordinates Module A reconnaissance checks for an authorized target."""

    def __init__(self, authorizer: TargetAuthorizer, http_client: SafeHttpClient) -> None:
        self._authorizer = authorizer
        self._http_client = http_client

    def run(self, target: str, explicit_authorization: bool = False) -> ReconResult:
        """Execute domain validation, DNS lookup, HTTP fetch, and technology fingerprinting."""
        validation = self._authorizer.assert_authorized(
            target, explicit_authorization=explicit_authorization
        )
        assert validation.normalized_url is not None
        assert validation.hostname is not None

        dns_result = analyze_dns(validation.hostname)
        response, redirect_chain = self._http_client.get(
            validation.normalized_url,
            explicit_authorization=explicit_authorization,
        )

        headers_dict = dict(response.headers)
        content_type = response.headers.get("Content-Type", "")
        fingerprint = fingerprint_http_response(
            headers=headers_dict,
            body=response.text,
            content_type=content_type,
        )

        findings: list[Finding] = []
        if fingerprint.server_banner:
            findings.append(
                Finding(
                    module="reconnaissance",
                    category="Information Disclosure",
                    title="Server Banner Exposed",
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.CONFIRMED,
                    evidence=f"Server: {fingerprint.server_banner}",
                    remediation="Suppress or generalize the Server response header.",
                )
            )
        if fingerprint.powered_by:
            findings.append(
                Finding(
                    module="reconnaissance",
                    category="Information Disclosure",
                    title="X-Powered-By Header Exposed",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    evidence=f"X-Powered-By: {fingerprint.powered_by}",
                    remediation="Remove the X-Powered-By header in framework/proxy configuration.",
                )
            )

        return ReconResult(
            target_url=validation.normalized_url,
            hostname=validation.hostname,
            resolved_ips=validation.resolved_ips,
            redirect_chain=redirect_chain,
            http_status=response.status_code,
            dns=dns_result,
            fingerprint=fingerprint,
            findings=findings,
        )
