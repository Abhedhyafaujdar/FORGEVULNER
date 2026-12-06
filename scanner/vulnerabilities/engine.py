from __future__ import annotations

from pydantic import BaseModel, Field

from backend.app.core.authorization import TargetAuthorizer
from scanner.http_client import SafeHttpClient
from scanner.models import Finding
from scanner.vulnerabilities.access_auth_checks import check_auth_and_access_indicators
from scanner.vulnerabilities.passive_checks import run_passive_content_checks
from scanner.vulnerabilities.reflection_checks import check_benign_reflection
from scanner.vulnerabilities.sqli_checks import detect_sql_error_signatures


class VulnerabilityAssessmentResult(BaseModel):
    """Aggregated Module E web vulnerability assessment output."""

    target_url: str
    http_status: int
    active_probes_enabled: bool = False
    findings: list[Finding] = Field(default_factory=list)


class VulnerabilityAssessmentEngine:
    """Coordinates passive-first and controlled non-destructive vulnerability checks."""

    def __init__(self, authorizer: TargetAuthorizer, http_client: SafeHttpClient) -> None:
        self._authorizer = authorizer
        self._http_client = http_client

    def assess(
        self,
        target: str,
        explicit_authorization: bool = False,
        enable_active_probes: bool = False,
    ) -> VulnerabilityAssessmentResult:
        """Run passive checks and optional benign active probes on an authorized target."""
        validation = self._authorizer.assert_authorized(
            target, explicit_authorization=explicit_authorization
        )
        assert validation.normalized_url is not None

        response, _ = self._http_client.get(
            validation.normalized_url,
            explicit_authorization=explicit_authorization,
        )
        content_type = response.headers.get("Content-Type", "")

        findings: list[Finding] = []
        findings.extend(run_passive_content_checks(validation.normalized_url, response.text))
        findings.extend(detect_sql_error_signatures(validation.normalized_url, response.text))
        findings.extend(
            check_auth_and_access_indicators(
                validation.normalized_url, response.text, content_type=content_type
            )
        )

        if enable_active_probes:
            findings.extend(
                check_benign_reflection(
                    validation.normalized_url,
                    self._http_client,
                    explicit_authorization=explicit_authorization,
                )
            )

        return VulnerabilityAssessmentResult(
            target_url=validation.normalized_url,
            http_status=response.status_code,
            active_probes_enabled=enable_active_probes,
            findings=findings,
        )
