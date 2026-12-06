from unittest.mock import MagicMock

import pytest

from backend.app.core.authorization import TargetAuthorizationError, TargetAuthorizer
from backend.app.core.config import ScanMode, Settings
from scanner.http.cookie_analyzer import analyze_cookies
from scanner.http.header_analyzer import analyze_security_headers
from scanner.http_client import SafeHttpClient
from scanner.reconnaissance.dns_analyzer import analyze_dns
from scanner.reconnaissance.tech_fingerprint import fingerprint_http_response


def test_dns_analyzer_skips_ip_literal() -> None:
    result = analyze_dns("127.0.0.1")
    assert result.is_ip_literal is True
    assert result.records == {}


def test_tech_fingerprint_detects_server_and_angular_juice_shop() -> None:
    html = """
    <html>
      <head><title>OWASP Juice Shop</title></head>
      <body><app-root ng-version="17.0.0"></app-root></body>
    </html>
    """
    result = fingerprint_http_response(
        headers={"Server": "nginx/1.24.0", "X-Powered-By": "Express"},
        body=html,
        content_type="text/html; charset=utf-8",
    )
    assert result.title == "OWASP Juice Shop"
    assert "Nginx" in result.technologies
    assert "Express.js" in result.technologies
    assert "Angular" in result.technologies
    assert "OWASP Juice Shop" in result.technologies


def test_http_header_analyzer_flags_missing_headers_on_https() -> None:
    statuses, findings = analyze_security_headers(
        headers={"Content-Type": "text/html", "X-Content-Type-Options": "nosniff"},
        scheme="https",
    )
    missing = {s.header for s in statuses if not s.present}
    assert "Content-Security-Policy" in missing
    assert "Strict-Transport-Security" in missing
    assert "X-Frame-Options" in missing
    assert any(f.title == "Missing Strict-Transport-Security (HSTS) Header" for f in findings)


def test_cookie_analyzer_detects_missing_security_attributes() -> None:
    cookies, findings = analyze_cookies(
        [
            "session=abc123; Path=/",
            "csrf=xyz; HttpOnly; Secure; SameSite=Strict",
        ],
        scheme="https",
    )
    assert len(cookies) == 2
    assert cookies[0].httponly is False
    assert cookies[1].httponly is True
    assert cookies[1].secure is True
    assert cookies[1].samesite == "Strict"
    assert len(findings) == 3  # session missing HttpOnly, Secure, SameSite


def test_safe_http_client_blocks_redirect_to_external_host() -> None:
    settings = Settings(scan_mode=ScanMode.LOCAL_ONLY)
    authorizer = TargetAuthorizer(
        settings,
        resolver=lambda host, _p: ["127.0.0.1"] if host == "localhost" else ["93.184.216.34"],
    )

    redirect_resp = MagicMock()
    redirect_resp.is_redirect = True
    redirect_resp.is_permanent_redirect = False
    redirect_resp.headers = {"Location": "https://example.com/admin"}

    mock_session = MagicMock()
    mock_session.get.return_value = redirect_resp

    client = SafeHttpClient(settings, authorizer, session=mock_session)
    with pytest.raises(TargetAuthorizationError):
        client.get("http://localhost:3000/")
