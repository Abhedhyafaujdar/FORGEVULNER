from __future__ import annotations

from datetime import UTC, datetime

from pydantic import BaseModel, Field

from backend.app.services.risk_engine import RiskSummary
from scanner.network.port_scanner import PortInfo


class ScanReport(BaseModel):
    """Canonical penetration testing report structure for JSON, HTML, and PDF exports."""

    scan_id: int | None = None
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    target_url: str
    hostname: str
    resolved_ips: list[str] = Field(default_factory=list)
    executive_summary: str
    scope: str
    methodology: str
    open_ports: list[PortInfo] = Field(default_factory=list)
    technologies: list[str] = Field(default_factory=list)
    risk_summary: RiskSummary
    conclusion: str
