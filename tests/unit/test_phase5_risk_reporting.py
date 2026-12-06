from backend.app.services.risk_engine import assess_risk
from reporting.html.exporter import export_html
from reporting.json.exporter import export_json
from reporting.models import ScanReport
from reporting.pdf.exporter import export_pdf
from scanner.models import Finding, Severity


def test_risk_engine_and_report_exporters_escape_html_and_build_pdf() -> None:
    findings = [
        Finding(
            module="http_security",
            category="Security Misconfiguration",
            title="Missing CSP",
            severity=Severity.MEDIUM,
            evidence="<script>alert(1)</script>",
            remediation="Add Content-Security-Policy header.",
        )
    ]
    summary = assess_risk(findings)
    assert summary.overall_rating == "Medium"
    assert summary.max_cvss_score == 5.3
    assert summary.severity_counts["medium"] == 1

    report = ScanReport(
        scan_id=1,
        target_url="http://127.0.0.1:8000/",
        hostname="127.0.0.1",
        resolved_ips=["127.0.0.1"],
        executive_summary="Test summary.",
        scope="Localhost",
        methodology="Automated",
        risk_summary=summary,
        conclusion="Fix CSP.",
    )

    json_out = export_json(report)
    assert '"overall_rating": "Medium"' in json_out

    html_out = export_html(report)
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out

    pdf_bytes = export_pdf(report)
    assert pdf_bytes.startswith(b"%PDF-")
