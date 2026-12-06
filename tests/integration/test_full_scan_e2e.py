from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from fastapi.testclient import TestClient
from sqlalchemy.orm import sessionmaker

from backend.app.core.config import ScanMode, Settings, get_settings
from backend.app.db.database import Base, create_db_engine, get_db
from backend.app.main import create_app


class _DemoLabHandler(BaseHTTPRequestHandler):
    def do_GET(self) -> None:  # noqa: N802
        body = (
            b"<html><head><title>Lab Portal</title></head>"
            b"<body><form method='post'><input type='password' name='pwd'></form></body>"
            b"</html>"
        )
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Server", "LabHTTP/1.0")
        self.send_header("Set-Cookie", "sid=lab123; Path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def test_full_scan_pipeline_against_local_http_server(tmp_path: Path) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", 0), _DemoLabHandler)
    port = server.server_address[1]
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()

    db_path = tmp_path / "e2e.db"
    test_engine = create_db_engine(f"sqlite:///{db_path.as_posix()}")
    Base.metadata.create_all(bind=test_engine)
    TestingSession = sessionmaker(
        bind=test_engine, autoflush=False, autocommit=False, expire_on_commit=False
    )
    test_settings = Settings(
        scan_mode=ScanMode.LOCAL_ONLY,
        database_url=f"sqlite:///{db_path.as_posix()}",
        audit_log_path=tmp_path / "audit.log",
    )

    app = create_app(test_settings)

    def _override_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_settings] = lambda: test_settings

    try:
        with TestClient(app) as client:
            run_resp = client.post(
                "/api/v1/scans/run",
                json={"target": f"http://127.0.0.1:{port}", "ports": [port]},
            )
            assert run_resp.status_code == 200
            report = run_resp.json()
            scan_id = report["scan_id"]
            assert any(p["port"] == port for p in report["open_ports"])
            assert report["risk_summary"]["total_findings"] >= 4

            list_resp = client.get("/api/v1/scans")
            assert list_resp.status_code == 200
            assert len(list_resp.json()) == 1

            get_resp = client.get(f"/api/v1/scans/{scan_id}")
            assert get_resp.status_code == 200
            assert get_resp.json()["scan_id"] == scan_id

            for fmt, expected_prefix in (
                ("json", b"{"),
                ("html", b"<!DOCTYPE html>"),
                ("pdf", b"%PDF-"),
            ):
                exp = client.get(f"/api/v1/scans/{scan_id}/export", params={"format": fmt})
                assert exp.status_code == 200
                assert exp.content.lstrip().startswith(expected_prefix)
    finally:
        app.dependency_overrides.clear()
        test_engine.dispose()
        server.shutdown()
        server.server_close()
