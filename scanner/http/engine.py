from __future__ import annotations

from urllib.parse import urlparse

from pydantic import BaseModel, Field

from backend.app.core.authorization import TargetAuthorizer
from scanner.http.cookie_analyzer import CookieSecurityStatus, analyze_cookies
from scanner.http.header_analyzer import SecurityHeaderStatus, analyze_security_headers
from scanner.http_client import SafeHttpClient
from scanner.models import Finding


class HttpSecurityResult(BaseModel):
    """Aggregated Module C HTTP security posture output."""

    target_url: str
    http_status: int
    headers: list[SecurityHeaderStatus] = Field(default_factory=list)
    cookies: list[CookieSecurityStatus] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)


class HttpSecurityEngine:
    """Coordinates Module C HTTP security header and cookie analysis."""

    def __init__(self, authorizer: TargetAuthorizer, http_client: SafeHttpClient) -> None:
        self._authorizer = authorizer
        self._http_client = http_client

    def run(self, target: str, explicit_authorization: bool = False) -> HttpSecurityResult:
        """Fetch an authorized target and evaluate HTTP security headers and cookies."""
        validation = self._authorizer.assert_authorized(
            target, explicit_authorization=explicit_authorization
        )
        assert validation.normalized_url is not None

        response, _ = self._http_client.get(
            validation.normalized_url,
            explicit_authorization=explicit_authorization,
        )
        scheme = urlparse(response.url or validation.normalized_url).scheme.lower() or "http"

        header_statuses, header_findings = analyze_security_headers(
            dict(response.headers), scheme=scheme
        )

        raw_cookies: list[str] = []
        if hasattr(response.raw, "headers") and hasattr(response.raw.headers, "getlist"):
            raw_cookies = response.raw.headers.getlist("Set-Cookie")
        elif "Set-Cookie" in response.headers:
            raw_cookies = [response.headers["Set-Cookie"]]

        cookie_statuses, cookie_findings = analyze_cookies(raw_cookies, scheme=scheme)

        return HttpSecurityResult(
            target_url=validation.normalized_url,
            http_status=response.status_code,
            headers=header_statuses,
            cookies=cookie_statuses,
            findings=[*header_findings, *cookie_findings],
        )
