from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.core.config import ScanMode, Settings, get_settings
from backend.app.main import create_app


def test_phase3_endpoints_enforce_target_authorization(tmp_path: Path) -> None:
    test_settings = Settings(
        scan_mode=ScanMode.LOCAL_ONLY,
        database_url=f"sqlite:///{(tmp_path / 'p3.db').as_posix()}",
        audit_log_path=tmp_path / "audit.log",
    )
    app = create_app(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings

    with TestClient(app) as client:
        net_blocked = client.post(
            "/api/v1/network/scan",
            json={"target": "https://example.com", "explicit_authorization": True},
        )
        assert net_blocked.status_code == 403

        tls_blocked = client.post(
            "/api/v1/tls/analyze",
            json={"target": "https://example.com", "explicit_authorization": True},
        )
        assert tls_blocked.status_code == 403
