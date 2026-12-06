from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated, Literal

import requests
from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.authorization import TargetAuthorizationError, TargetAuthorizer
from backend.app.core.config import Settings, get_settings
from backend.app.db.database import get_db
from backend.app.db.models import FindingRecord, Scan, Target
from backend.app.services.risk_engine import assess_risk
from reporting.html.exporter import export_html
from reporting.json.exporter import export_json
from reporting.models import ScanReport
from reporting.pdf.exporter import export_pdf
from scanner.http.engine import HttpSecurityEngine
from scanner.http_client import SafeHttpClient
from scanner.models import Confidence, Finding, Severity
from scanner.network.port_scanner import PortInfo, TcpPortScanner
from scanner.reconnaissance.engine import ReconEngine
from scanner.tls.analyzer import TlsAnalyzer
from scanner.vulnerabilities.engine import VulnerabilityAssessmentEngine

router = APIRouter(prefix="/scans", tags=["Scans & Reporting (Modules F & G)"])


class FullScanRequest(BaseModel):
    """Request payload to run a full assessment and persist results."""

    target: str = Field(..., min_length=1, max_length=512)
    explicit_authorization: bool = Field(default=False)
    enable_active_probes: bool = Field(default=False)
    ports: list[int] | None = Field(default=None)


class ScanSummaryItem(BaseModel):
    """Lightweight scan history item."""

    scan_id: int
    target_url: str
    status: str
    findings_count: int
    overall_risk: str = "Informational"
    duration_seconds: float | None = None
    created_at: datetime


@router.post("/run", response_model=ScanReport, summary="Run full assessment and generate report")
def run_full_scan(
    payload: FullScanRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ScanReport:
    """Execute Modules A-F against an authorized target and persist findings in SQLite."""
    authorizer = TargetAuthorizer(settings)
    try:
        validation = authorizer.assert_authorized(
            payload.target, explicit_authorization=payload.explicit_authorization
        )
    except TargetAuthorizationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    assert validation.normalized_url is not None
    assert validation.hostname is not None

    target_row = db.scalar(
        select(Target).where(Target.normalized_url == validation.normalized_url)
    )
    if target_row is None:
        target_row = Target(
            raw_url=payload.target,
            normalized_url=validation.normalized_url,
            hostname=validation.hostname,
            resolved_ips=",".join(validation.resolved_ips),
            explicitly_authorized=payload.explicit_authorization,
        )
        db.add(target_row)
        db.flush()

    scan_row = Scan(target_id=target_row.id, status="running", started_at=datetime.now(UTC))
    db.add(scan_row)
    db.flush()

    http_client = SafeHttpClient(settings, authorizer)
    all_findings: list[Finding] = []
    open_ports = []
    technologies: list[str] = []

    try:
        recon_res = ReconEngine(authorizer, http_client).run(
            validation.normalized_url, explicit_authorization=payload.explicit_authorization
        )
        technologies = recon_res.fingerprint.technologies
        all_findings.extend(recon_res.findings)

        http_res = HttpSecurityEngine(authorizer, http_client).run(
            validation.normalized_url, explicit_authorization=payload.explicit_authorization
        )
        all_findings.extend(http_res.findings)

        net_res = TcpPortScanner(authorizer).scan(
            validation.normalized_url,
            ports=payload.ports,
            explicit_authorization=payload.explicit_authorization,
        )
        open_ports = net_res.open_ports
        all_findings.extend(net_res.findings)

        if validation.scheme == "https":
            try:
                tls_res = TlsAnalyzer(authorizer).analyze(
                    validation.normalized_url,
                    explicit_authorization=payload.explicit_authorization,
                )
                all_findings.extend(tls_res.findings)
            except OSError:
                pass

        vuln_res = VulnerabilityAssessmentEngine(authorizer, http_client).assess(
            validation.normalized_url,
            explicit_authorization=payload.explicit_authorization,
            enable_active_probes=payload.enable_active_probes,
        )
        all_findings.extend(vuln_res.findings)
    except requests.RequestException as exc:
        scan_row.status = "failed"
        scan_row.error_message = str(exc)
        scan_row.completed_at = datetime.now(UTC)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Target HTTP request failed: {exc}",
        ) from exc

    risk_summary = assess_risk(all_findings)
    for item in risk_summary.findings:
        db.add(
            FindingRecord(
                scan_id=scan_row.id,
                module=item.module,
                category=item.category,
                title=item.title,
                severity=item.severity.value,
                cvss_score=item.cvss_score,
                cvss_vector=item.cvss_vector,
                confidence=item.confidence.value,
                requires_manual_validation=item.requires_manual_validation,
                evidence=item.evidence,
                remediation=item.remediation,
            )
        )

    scan_row.open_ports_json = json.dumps([p.model_dump() for p in open_ports])
    scan_row.technologies_json = json.dumps(technologies)
    scan_row.status = "completed"
    scan_row.completed_at = datetime.now(UTC)
    db.commit()

    return ScanReport(
        scan_id=scan_row.id,
        target_url=validation.normalized_url,
        hostname=validation.hostname,
        resolved_ips=validation.resolved_ips,
        executive_summary=(
            f"Assessment of {validation.normalized_url} identified {risk_summary.total_findings} "
            f"findings with an overall risk rating of {risk_summary.overall_rating}."
        ),
        scope=(
            f"Authorized target: {validation.normalized_url} "
            f"(policy: {settings.scan_mode.value})."
        ),
        methodology=(
            "Automated reconnaissance, port discovery, HTTP/TLS posture analysis, "
            "and passive-first web vulnerability assessment."
        ),
        open_ports=open_ports,
        technologies=technologies,
        risk_summary=risk_summary,
        conclusion=(
            "Prioritize remediation of High/Medium findings and manually validate "
            "all items marked as requiring manual verification."
        ),
    )


def _build_report_from_scan(scan: Scan) -> ScanReport:
    findings = [
        Finding(
            module=f.module,
            category=f.category,
            title=f.title,
            severity=Severity(f.severity),
            confidence=Confidence(f.confidence),
            requires_manual_validation=f.requires_manual_validation,
            evidence=f.evidence,
            remediation=f.remediation,
            cvss_score=f.cvss_score,
            cvss_vector=f.cvss_vector,
        )
        for f in scan.findings
    ]
    risk_summary = assess_risk(findings)
    open_ports = [PortInfo(**item) for item in json.loads(scan.open_ports_json or "[]")]
    technologies = list(json.loads(scan.technologies_json or "[]"))
    return ScanReport(
        scan_id=scan.id,
        target_url=scan.target.normalized_url,
        hostname=scan.target.hostname,
        resolved_ips=[ip for ip in scan.target.resolved_ips.split(",") if ip],
        executive_summary=(
            f"Assessment of {scan.target.normalized_url} identified "
            f"{risk_summary.total_findings} findings ({risk_summary.overall_rating} overall risk)."
        ),
        scope=f"Authorized target: {scan.target.normalized_url}.",
        methodology="FORGEVULNER automated assessment + manual validation workflow.",
        open_ports=open_ports,
        technologies=technologies,
        risk_summary=risk_summary,
        conclusion="Review and remediate findings according to severity and business impact.",
    )


@router.get("", response_model=list[ScanSummaryItem], summary="List recent scans")
def list_scans(db: Annotated[Session, Depends(get_db)]) -> list[ScanSummaryItem]:
    """Return recent scans stored in SQLite."""
    scans = db.scalars(select(Scan).order_by(Scan.id.desc()).limit(25)).all()
    severity_rank = ["critical", "high", "medium", "low", "informational"]
    items: list[ScanSummaryItem] = []
    for s in scans:
        sev_set = {f.severity.lower() for f in s.findings}
        overall = next((lvl.title() for lvl in severity_rank if lvl in sev_set), "Informational")
        duration = (
            round((s.completed_at - s.started_at).total_seconds(), 1)
            if s.started_at and s.completed_at
            else None
        )
        items.append(
            ScanSummaryItem(
                scan_id=s.id,
                target_url=s.target.normalized_url,
                status=s.status,
                findings_count=len(s.findings),
                overall_risk=overall,
                duration_seconds=duration,
                created_at=s.created_at,
            )
        )
    return items


@router.get("/{scan_id}", response_model=ScanReport, summary="Retrieve a persisted scan report")
def get_scan_report(scan_id: int, db: Annotated[Session, Depends(get_db)]) -> ScanReport:
    """Return the structured ScanReport for a persisted scan ID."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return _build_report_from_scan(scan)


@router.post("/{scan_id}/cancel", summary="Request cancellation of an active or pending scan")
def cancel_scan(scan_id: int, db: Annotated[Session, Depends(get_db)]) -> dict[str, str | int]:
    """Mark a scan as cancel-requested."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    scan.cancel_requested = True
    if scan.status in {"pending", "running"}:
        scan.status = "canceled"
        scan.completed_at = datetime.now(UTC)
    db.commit()
    return {"scan_id": scan.id, "status": scan.status}


@router.get("/{scan_id}/export", summary="Export a completed scan report as JSON, HTML, or PDF")
def export_scan_report(
    scan_id: int,
    db: Annotated[Session, Depends(get_db)],
    format: Annotated[Literal["json", "html", "pdf"], Query()] = "json",
) -> Response:
    """Export a persisted scan report in JSON, HTML, or PDF format."""
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    report = _build_report_from_scan(scan)

    if format == "json":
        return Response(
            content=export_json(report),
            media_type="application/json",
            headers={
                "Content-Disposition": f"attachment; filename=forgevulner_scan_{scan_id}.json"
            },
        )
    if format == "html":
        return Response(
            content=export_html(report),
            media_type="text/html",
            headers={
                "Content-Disposition": f"attachment; filename=forgevulner_scan_{scan_id}.html"
            },
        )
    return Response(
        content=export_pdf(report),
        media_type="application/pdf",
        headers={"Content-Disposition": f"attachment; filename=forgevulner_scan_{scan_id}.pdf"},
    )
