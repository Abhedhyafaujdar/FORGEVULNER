from pathlib import Path
from unittest.mock import MagicMock

from fastapi.testclient import TestClient

from backend.app.core.authorization import TargetAuthorizer
from backend.app.core.config import ScanMode, Settings, get_settings
from backend.app.main import create_app
from scanner.http_client import SafeHttpClient
from scanner.vulnerabilities.access_auth_checks import check_auth_and_access_indicators
from scanner.vulnerabilities.passive_checks import run_passive_content_checks
from scanner.vulnerabilities.reflection_checks import check_benign_reflection
from scanner.vulnerabilities.sqli_checks import detect_sql_error_signatures


def test_passive_checks_detect_stack_trace_and_sql_errors() -> None:
    body = "Traceback (most recent call last): sqlite3.OperationalError: near 'SELECT'"
    passive = run_passive_content_checks("http://127.0.0.1:8000/", body)
    sqli = detect_sql_error_signatures("http://127.0.0.1:8000/", body)

    assert len(passive) == 1
    assert passive[0].requires_manual_validation is True
    assert len(sqli) == 1
    assert sqli[0].requires_manual_validation is True


def test_auth_and_idor_indicators_detect_cleartext_login_and_numeric_id() -> None:
    html = '<form method="post"><input type="password" name="pw"></form>'
    findings = check_auth_and_access_indicators(
        "http://127.0.0.1:3000/users/42",
        html,
        content_type="text/html",
    )
    categories = {f.category for f in findings}
    assert "Insecure Direct Object Reference (IDOR)" in categories
    assert "Authentication Weakness" in categories


def test_benign_reflection_probe_flags_unencoded_canary_for_manual_validation() -> None:
    settings = Settings(scan_mode=ScanMode.LOCAL_ONLY)
    authorizer = TargetAuthorizer(settings, resolver=lambda _h, _p: ["127.0.0.1"])

    def _fake_get(url: str, **_kwargs):
        resp = MagicMock()
        resp.is_redirect = False
        resp.is_permanent_redirect = False
        resp.headers = {"Content-Type": "text/html"}
        resp.text = f"<html><body>Search: {url}</body></html>"
        return resp

    mock_session = MagicMock()
    mock_session.get.side_effect = _fake_get
    client = SafeHttpClient(settings, authorizer, session=mock_session)

    findings = check_benign_reflection("http://127.0.0.1:3000/search?q=test", client)
    assert len(findings) == 1
    assert findings[0].requires_manual_validation is True


def test_phase4_endpoint_enforces_authorization(tmp_path: Path) -> None:
    test_settings = Settings(
        scan_mode=ScanMode.LOCAL_ONLY,
        database_url=f"sqlite:///{(tmp_path / 'p4.db').as_posix()}",
        audit_log_path=tmp_path / "audit.log",
    )
    app = create_app(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings

    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/vulnerabilities/assess",
            json={"target": "https://example.com", "explicit_authorization": True},
        )
        assert resp.status_code == 403
