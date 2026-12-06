from __future__ import annotations

from pydantic import BaseModel

from scanner.models import Confidence, Finding, Severity


class CookieSecurityStatus(BaseModel):
    """Security attribute evaluation for a single Set-Cookie header."""

    name: str
    httponly: bool
    secure: bool
    samesite: str | None = None


def analyze_cookies(
    set_cookie_headers: list[str],
    scheme: str = "http",
) -> tuple[list[CookieSecurityStatus], list[Finding]]:
    """Inspect Set-Cookie headers for HttpOnly, Secure, and SameSite attributes."""
    results: list[CookieSecurityStatus] = []
    findings: list[Finding] = []

    for raw_cookie in set_cookie_headers:
        parts = [part.strip() for part in raw_cookie.split(";") if part.strip()]
        if not parts or "=" not in parts[0]:
            continue

        cookie_name = parts[0].split("=", 1)[0].strip()
        attr_lower = {p.lower() for p in parts[1:]}
        httponly = "httponly" in attr_lower
        secure = "secure" in attr_lower

        samesite: str | None = None
        for p in parts[1:]:
            if p.lower().startswith("samesite="):
                samesite = p.split("=", 1)[1].strip()
                break

        results.append(
            CookieSecurityStatus(
                name=cookie_name,
                httponly=httponly,
                secure=secure,
                samesite=samesite,
            )
        )

        if not httponly:
            findings.append(
                Finding(
                    module="http_security",
                    category="Session Management",
                    title=f"Cookie '{cookie_name}' Missing HttpOnly Flag",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    evidence=f"Set-Cookie for '{cookie_name}' lacks HttpOnly.",
                    remediation="Add the HttpOnly attribute to prevent client-side script access.",
                )
            )
        if scheme == "https" and not secure:
            findings.append(
                Finding(
                    module="http_security",
                    category="Session Management",
                    title=f"Cookie '{cookie_name}' Missing Secure Flag",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    evidence=f"HTTPS Set-Cookie for '{cookie_name}' lacks Secure.",
                    remediation="Add the Secure attribute so the cookie is only sent over HTTPS.",
                )
            )
        if samesite is None:
            findings.append(
                Finding(
                    module="http_security",
                    category="Session Management",
                    title=f"Cookie '{cookie_name}' Missing SameSite Attribute",
                    severity=Severity.LOW,
                    confidence=Confidence.CONFIRMED,
                    evidence=f"Set-Cookie for '{cookie_name}' lacks SameSite.",
                    remediation="Set SameSite=Lax or SameSite=Strict to mitigate CSRF.",
                )
            )

    return results, findings
