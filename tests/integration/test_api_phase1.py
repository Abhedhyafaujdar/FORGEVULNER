from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from backend.app.core.config import ScanMode, Settings, get_settings
from backend.app.db.database import Base, create_db_engine, get_db
from backend.app.db.models import AuditEvent
from backend.app.main import create_app


@pytest.fixture
def test_client(tmp_path: Path) -> Generator[tuple[TestClient, sessionmaker]]:
    db_path = tmp_path / "test_forgevulner.db"
    test_engine = create_db_engine(f"sqlite:///{db_path.as_posix()}")
    Base.metadata.create_all(bind=test_engine)
    TestingSessionLocal = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )

    test_settings = Settings(
        scan_mode=ScanMode.LOCAL_ONLY,
        database_url=f"sqlite:///{db_path.as_posix()}",
        audit_log_path=tmp_path / "audit.log",
    )

    app = create_app(test_settings)

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    app.dependency_overrides[get_settings] = lambda: test_settings

    with TestClient(app) as client:
        yield client, TestingSessionLocal

    app.dependency_overrides.clear()
    test_engine.dispose()


def test_health_endpoint_returns_ok(test_client: tuple[TestClient, sessionmaker]) -> None:
    client, _ = test_client
    response = client.get("/api/v1/health")

    assert response.status_code == 200
    data = response.json()
    assert data["status"] == "ok"
    assert data["app_name"] == "FORGEVULNER"
    assert data["scan_mode"] == "local_only"
    assert data["database"] == "connected"


def test_target_validation_endpoint_and_audit_trail(
    test_client: tuple[TestClient, sessionmaker],
) -> None:
    client, session_factory = test_client

    ok_resp = client.post(
        "/api/v1/targets/validate",
        json={"target": "http://127.0.0.1:3000", "explicit_authorization": False},
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["validation"]["authorized"] is True

    blocked_resp = client.post(
        "/api/v1/targets/validate",
        json={"target": "https://example.com", "explicit_authorization": True},
    )
    assert blocked_resp.status_code == 200
    assert blocked_resp.json()["validation"]["authorized"] is False

    with session_factory() as db:
        events = db.scalars(select(AuditEvent).order_by(AuditEvent.id)).all()
        assert len(events) == 2
        assert events[0].outcome == "authorized"
        assert events[1].outcome == "rejected"
