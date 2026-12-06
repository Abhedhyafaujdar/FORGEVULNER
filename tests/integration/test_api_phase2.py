from pathlib import Path

from fastapi.testclient import TestClient

from backend.app.core.config import ScanMode, Settings, get_settings
from backend.app.main import create_app


def test_root_endpoint_and_phase2_authorization_enforcement(tmp_path: Path) -> None:
    test_settings = Settings(
        scan_mode=ScanMode.LOCAL_ONLY,
        database_url=f"sqlite:///{(tmp_path / 'p2.db').as_posix()}",
        audit_log_path=tmp_path / "audit.log",
    )
    app = create_app(test_settings)
    app.dependency_overrides[get_settings] = lambda: test_settings

    with TestClient(app) as client:
        root_resp = client.get("/")
        assert root_resp.status_code == 200
        assert root_resp.json()["app"] == "FORGEVULNER"
        assert root_resp.json()["docs"] == "/docs"

        recon_blocked = client.post(
            "/api/v1/recon/analyze",
            json={"target": "https://example.com", "explicit_authorization": True},
        )
        assert recon_blocked.status_code == 403

        http_blocked = client.post(
            "/api/v1/http/analyze",
            json={"target": "https://example.com", "explicit_authorization": True},
        )
        assert http_blocked.status_code == 403
