from __future__ import annotations

import os
from typing import Any

import requests

DEFAULT_API_URL = os.getenv("FORGEVULNER_API_URL", "http://127.0.0.1:8000")


class ForgevulnerApiClient:
    """HTTP client for communicating with the FORGEVULNER FastAPI backend."""

    def __init__(self, base_url: str = DEFAULT_API_URL, timeout: float = 30.0) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout

    def health(self) -> dict[str, Any]:
        resp = requests.get(f"{self.base_url}/api/v1/health", timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def validate_target(
        self, target: str, explicit_authorization: bool = False
    ) -> dict[str, Any]:
        resp = requests.post(
            f"{self.base_url}/api/v1/targets/validate",
            json={"target": target, "explicit_authorization": explicit_authorization},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.json()

    def run_full_scan(
        self,
        target: str,
        explicit_authorization: bool = False,
        enable_active_probes: bool = False,
    ) -> dict[str, Any]:
        resp = requests.post(
            f"{self.base_url}/api/v1/scans/run",
            json={
                "target": target,
                "explicit_authorization": explicit_authorization,
                "enable_active_probes": enable_active_probes,
            },
            timeout=60.0,
        )
        resp.raise_for_status()
        return resp.json()

    def list_scans(self) -> list[dict[str, Any]]:
        resp = requests.get(f"{self.base_url}/api/v1/scans", timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def get_scan(self, scan_id: int) -> dict[str, Any]:
        resp = requests.get(f"{self.base_url}/api/v1/scans/{scan_id}", timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()

    def download_report(self, scan_id: int, fmt: str) -> bytes:
        resp = requests.get(
            f"{self.base_url}/api/v1/scans/{scan_id}/export",
            params={"format": fmt},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        return resp.content

    def list_audit_events(self) -> list[dict[str, Any]]:
        resp = requests.get(f"{self.base_url}/api/v1/targets/audit-events", timeout=self.timeout)
        resp.raise_for_status()
        return resp.json()
