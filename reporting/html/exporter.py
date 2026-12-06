from jinja2 import Environment, select_autoescape

from reporting.models import ScanReport

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>FORGEVULNER Security Report - {{ report.hostname }}</title>
  <style>
    body { font-family: Arial, sans-serif; margin: 2rem; color: #1f2937; }
    h1, h2 { color: #0f172a; border-bottom: 1px solid #e2e8f0; padding-bottom: 0.3rem; }
    .meta { background: #f8fafc; padding: 1rem; border-radius: 6px; margin-bottom: 1.5rem; }
    .badge { display: inline-block; padding: 2px 8px; border-radius: 4px; font-weight: bold; }
    .critical { background: #fee2e2; color: #991b1b; }
    .high { background: #ffedd5; color: #9a3412; }
    .medium { background: #fef3c7; color: #92400e; }
    .low { background: #e0f2fe; color: #075985; }
    .informational { background: #f1f5f9; color: #334155; }
    .finding { border: 1px solid #cbd5e1; border-radius: 6px; padding: 1rem; margin-bottom: 1rem; }
  </style>
</head>
<body>
  <h1>FORGEVULNER Security Assessment Report</h1>
  <div class="meta">
    <p><strong>Target:</strong> {{ report.target_url }}</p>
    <p><strong>Overall Risk:</strong> {{ report.risk_summary.overall_rating }}
       (Max CVSS: {{ report.risk_summary.max_cvss_score }})</p>
    <p><strong>Generated At:</strong> {{ report.generated_at.isoformat() }}</p>
  </div>

  <h2>Executive Summary</h2>
  <p>{{ report.executive_summary }}</p>

  <h2>Scope &amp; Methodology</h2>
  <p><strong>Scope:</strong> {{ report.scope }}</p>
  <p><strong>Methodology:</strong> {{ report.methodology }}</p>

  <h2>Reconnaissance &amp; Attack Surface</h2>
  <p><strong>Resolved IPs:</strong> {{ report.resolved_ips | join(", ") or "None" }}</p>
  <p><strong>Detected Technologies:</strong>
    {{ report.technologies | join(", ") or "None detected" }}</p>
  <p><strong>Open TCP Ports:</strong>
    {% if report.open_ports %}
      {% for p in report.open_ports %}
        {{ p.port }}/{{ p.protocol }} ({{ p.service }}){% if not loop.last %}, {% endif %}
      {% endfor %}
    {% else %}
      None detected
    {% endif %}
  </p>

  <h2>Findings ({{ report.risk_summary.total_findings }})</h2>
  {% for f in report.risk_summary.findings %}
  <div class="finding">
    <h3>
      {{ f.title }}
      <span class="badge {{ f.severity.value }}">{{ f.severity.value | upper }}</span>
    </h3>
    <p><strong>Module:</strong> {{ f.module }} | <strong>Category:</strong> {{ f.category }} |
       <strong>CVSS:</strong> {{ f.cvss_score }} |
       <strong>Manual Validation:</strong>
       {{ "Required" if f.requires_manual_validation else "No" }}</p>
    <p><strong>Evidence:</strong> {{ f.evidence }}</p>
    <p><strong>Business Impact:</strong> {{ f.business_impact }}</p>
    <p><strong>Remediation:</strong> {{ f.remediation }}</p>
  </div>
  {% endfor %}

  <h2>Conclusion</h2>
  <p>{{ report.conclusion }}</p>
</body>
</html>
"""

_ENV = Environment(autoescape=select_autoescape(enabled_extensions=("html", "xml"), default=True))


def export_html(report: ScanReport) -> str:
    """Render a ScanReport to an auto-escaped HTML document."""
    template = _ENV.from_string(_HTML_TEMPLATE)
    return template.render(report=report)
