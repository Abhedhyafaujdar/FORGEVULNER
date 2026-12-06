from io import BytesIO
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

from reporting.models import ScanReport


def export_pdf(report: ScanReport) -> bytes:
    """Render a ScanReport to PDF bytes using ReportLab."""
    buffer = BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter, title=f"FORGEVULNER - {report.hostname}")
    styles = getSampleStyleSheet()
    story = [
        Paragraph("FORGEVULNER Security Assessment Report", styles["Title"]),
        Spacer(1, 12),
        Paragraph(f"<b>Target:</b> {escape(report.target_url)}", styles["Normal"]),
        Paragraph(
            f"<b>Overall Risk:</b> {escape(report.risk_summary.overall_rating)} "
            f"(Max CVSS: {report.risk_summary.max_cvss_score})",
            styles["Normal"],
        ),
        Spacer(1, 12),
        Paragraph("Executive Summary", styles["Heading2"]),
        Paragraph(escape(report.executive_summary), styles["Normal"]),
        Spacer(1, 10),
        Paragraph("Reconnaissance & Attack Surface", styles["Heading2"]),
        Paragraph(
            f"<b>Technologies:</b> {escape(', '.join(report.technologies) or 'None detected')}",
            styles["Normal"],
        ),
        Paragraph(
            "<b>Open Ports:</b> "
            + escape(
                ", ".join(f"{p.port}/{p.protocol} ({p.service})" for p in report.open_ports)
                or "None detected"
            ),
            styles["Normal"],
        ),
        Spacer(1, 12),
        Paragraph(f"Findings ({report.risk_summary.total_findings})", styles["Heading2"]),
    ]

    for finding in report.risk_summary.findings:
        story.append(
            Paragraph(
                f"<b>[{escape(finding.severity.value.upper())}] {escape(finding.title)}</b> "
                f"(CVSS {finding.cvss_score})",
                styles["Heading3"],
            )
        )
        story.append(Paragraph(f"<b>Evidence:</b> {escape(finding.evidence)}", styles["Normal"]))
        story.append(
            Paragraph(f"<b>Remediation:</b> {escape(finding.remediation)}", styles["Normal"])
        )
        story.append(Spacer(1, 8))

    story.append(Spacer(1, 12))
    story.append(Paragraph("Conclusion", styles["Heading2"]))
    story.append(Paragraph(escape(report.conclusion), styles["Normal"]))

    doc.build(story)
    return buffer.getvalue()
