from __future__ import annotations

import html
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import altair as alt
import pandas as pd
import requests
import streamlit as st

_PROJECT_ROOT = str(Path(__file__).resolve().parents[1])
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from dashboard.api_client import ForgevulnerApiClient  # noqa: E402

st.set_page_config(
    page_title="FORGEVULNER | Security Assessment Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

_CUSTOM_CSS = """
<style>
  .block-container { padding-top: 1.4rem; padding-bottom: 2rem; max-width: 1380px; }
  header[data-testid="stHeader"] { background: transparent; }
  section[data-testid="stSidebar"] {
    background-color: #1B2534;
    border-right: 1px solid #2A384C;
  }
  .fv-topbar {
    display: flex; justify-content: space-between; align-items: center;
    padding: 0.4rem 0 1rem 0; border-bottom: 1px solid #263447; margin-bottom: 1.2rem;
  }
  .fv-breadcrumb { color: #94A3B8; font-size: 0.9rem; font-weight: 500; }
  .fv-pills { display: flex; gap: 0.6rem; align-items: center; }
  .fv-pill {
    background: #1F2C3E; border: 1px solid #2E3F56; border-radius: 999px;
    padding: 0.3rem 0.85rem; font-size: 0.8rem; color: #CBD5E1;
  }
  .fv-dot-ok { color: #22C55E; margin-right: 4px; }
  .fv-dot-err { color: #EF4444; margin-right: 4px; }
  .fv-card {
    background: #1B2534; border: 1px solid #2A384C; border-radius: 12px;
    padding: 1.1rem 1.25rem; margin-bottom: 1rem;
  }
  .fv-kpi-val { font-size: 1.75rem; font-weight: 700; color: #F8FAFC; line-height: 1.2; }
  .fv-kpi-lbl { font-size: 0.82rem; color: #94A3B8; margin-top: 0.25rem; }
  .fv-section-title { font-size: 1.02rem; font-weight: 600; color: #F1F5F9; margin-bottom: 0.7rem; }
  .fv-badge {
    display: inline-block; padding: 2px 9px; border-radius: 6px;
    font-size: 0.74rem; font-weight: 600; letter-spacing: 0.02em;
  }
  .fv-critical { background: rgba(239,68,68,0.18); color: #FCA5A5; border: 1px solid rgba(239,68,68,0.35); }
  .fv-high { background: rgba(249,115,22,0.18); color: #FDBA74; border: 1px solid rgba(249,115,22,0.35); }
  .fv-medium { background: rgba(234,179,8,0.18); color: #FDE047; border: 1px solid rgba(234,179,8,0.35); }
  .fv-low { background: rgba(59,130,246,0.18); color: #93C5FD; border: 1px solid rgba(59,130,246,0.35); }
  .fv-informational { background: rgba(148,163,184,0.16); color: #CBD5E1; border: 1px solid rgba(148,163,184,0.3); }
  .fv-completed { background: rgba(34,197,94,0.16); color: #86EFAC; border: 1px solid rgba(34,197,94,0.32); }
  .fv-tech-chip {
    display: inline-block; background: #243246; border: 1px solid #334660;
    color: #CBD5E1; padding: 2px 8px; border-radius: 6px; font-size: 0.75rem; margin: 2px 4px 2px 0;
  }
  .fv-timeline-item {
    display: flex; align-items: flex-start; gap: 0.65rem;
    padding: 0.45rem 0; border-bottom: 1px solid #243246; font-size: 0.83rem;
  }
  .fv-timeline-item:last-child { border-bottom: none; }
  .fv-tbl { width: 100%; border-collapse: collapse; font-size: 0.84rem; }
  .fv-tbl th {
    text-align: left; color: #94A3B8; font-weight: 600;
    padding: 0.55rem 0.6rem; border-bottom: 1px solid #2A384C;
  }
  .fv-tbl td { padding: 0.65rem 0.6rem; border-bottom: 1px solid #233043; color: #E2E8F0; }
  .fv-kv-row {
    display: flex; justify-content: space-between; align-items: center;
    padding: 0.45rem 0; border-bottom: 1px solid #243246; font-size: 0.85rem;
  }
  .fv-kv-row:last-child { border-bottom: none; }
  .fv-kv-key { color: #94A3B8; }
</style>
"""
st.markdown(_CUSTOM_CSS, unsafe_allow_html=True)

client = ForgevulnerApiClient()

try:
    health_data: dict[str, Any] | None = client.health()
    backend_ok = True
except requests.RequestException:
    health_data = None
    backend_ok = False

try:
    scan_history = client.list_scans() if backend_ok else []
except requests.RequestException:
    scan_history = []

if "latest_report" not in st.session_state and scan_history:
    try:
        st.session_state["latest_report"] = client.get_scan(int(scan_history[0]["scan_id"]))
    except requests.RequestException:
        pass

# --- Sidebar ---
with st.sidebar:
    st.markdown(
        "<div style='display:flex;align-items:center;gap:10px;padding:4px 0 14px 0;'>"
        "<span style='font-size:1.5rem;'>🛡️</span>"
        "<span style='font-size:1.25rem;font-weight:800;letter-spacing:0.04em;color:#F8FAFC;'>FORGEVULNER</span>"
        "</div>",
        unsafe_allow_html=True,
    )
    nav_pages = [
        "Overview",
        "New Assessment",
        "Scan History",
        "Findings",
        "Reports",
        "Audit Log",
        "Settings",
    ]
    active_page = st.radio("Navigation", nav_pages, label_visibility="collapsed")

    st.markdown("<div style='height:140px;'></div>", unsafe_allow_html=True)
    status_dot = "<span class='fv-dot-ok'>●</span>Connected" if backend_ok else "<span class='fv-dot-err'>●</span>Offline"
    scan_mode_lbl = (
        "Local only (127.0.0.1)"
        if (health_data and health_data.get("scan_mode") == "local_only")
        else (health_data.get("scan_mode", "Unknown") if health_data else "Unavailable")
    )
    st.markdown(
        f"""
        <div class="fv-card" style="padding:0.85rem 1rem;margin-bottom:0;">
          <div style="font-size:0.75rem;color:#94A3B8;">API Status</div>
          <div style="font-size:0.86rem;font-weight:600;color:#E2E8F0;margin-bottom:0.6rem;">{status_dot}</div>
          <div style="font-size:0.75rem;color:#94A3B8;">Scan Mode</div>
          <div style="font-size:0.83rem;font-weight:500;color:#CBD5E1;">{html.escape(str(scan_mode_lbl))}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

# --- Top Bar ---
dot_html = "<span class='fv-dot-ok'>●</span>Backend: Connected" if backend_ok else "<span class='fv-dot-err'>●</span>Backend: Offline"
today_str = datetime.now().strftime("%b %d, %Y")
st.markdown(
    f"""
    <div class="fv-topbar">
      <div class="fv-breadcrumb">🏠 &nbsp;{html.escape(active_page)}</div>
      <div class="fv-pills">
        <div class="fv-pill">{dot_html}</div>
        <div class="fv-pill">📅 {today_str}</div>
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)


def _render_assessment_launcher() -> None:
    st.markdown('<div class="fv-card">', unsafe_allow_html=True)
    st.markdown('<div class="fv-section-title">New assessment</div>', unsafe_allow_html=True)
    c_url, c_auth, c_probe, c_val, c_run = st.columns([3.2, 2.0, 1.8, 1.2, 1.3])
    with c_url:
        target_url = st.text_input(
            "Target URL",
            value="http://127.0.0.1:8000",
            help="Local lab target (loopback) for authorized testing.",
        )
    with c_auth:
        st.markdown("<div style='height:1.65rem;'></div>", unsafe_allow_html=True)
        explicit_auth = st.checkbox("Explicit authorization confirmed", value=False)
    with c_probe:
        st.markdown("<div style='height:1.65rem;'></div>", unsafe_allow_html=True)
        active_probes = st.toggle("Benign reflection probes", value=False)
    with c_val:
        st.markdown("<div style='height:1.65rem;'></div>", unsafe_allow_html=True)
        val_btn = st.button("Validate scope", use_container_width=True)
    with c_run:
        st.markdown("<div style='height:1.65rem;'></div>", unsafe_allow_html=True)
        run_btn = st.button("▶ Run assessment", type="primary", use_container_width=True)

    if val_btn:
        try:
            res = client.validate_target(target_url, explicit_authorization=explicit_auth)
            val = res["validation"]
            if val["authorized"]:
                st.success(f"Authorized: {val['reason']}")
            else:
                st.error(f"Rejected: {val['reason']}")
        except requests.RequestException as exc:
            st.error(f"Validation failed: {exc}")

    if run_btn:
        with st.spinner("Running Modules A–F..."):
            try:
                report = client.run_full_scan(
                    target_url,
                    explicit_authorization=explicit_auth,
                    enable_active_probes=active_probes,
                )
                st.session_state["latest_report"] = report
                st.rerun()
            except requests.HTTPError as exc:
                detail = exc.response.json().get("detail", str(exc)) if exc.response else str(exc)
                st.error(f"Scan blocked or failed: {detail}")
            except requests.RequestException as exc:
                st.error(f"Connection error: {exc}")
    st.markdown("</div>", unsafe_allow_html=True)


def _severity_badge(sev: str) -> str:
    cls = sev.lower()
    if cls not in {"critical", "high", "medium", "low", "informational"}:
        cls = "informational"
    return f"<span class='fv-badge fv-{cls}'>{html.escape(sev.title())}</span>"


def _render_overview(report: dict[str, Any] | None) -> None:
    st.markdown("## Security overview")
    st.caption("Authorized application assessments and findings")

    _render_assessment_launcher()

    risk = report["risk_summary"] if report else None
    total_findings = risk["total_findings"] if risk else 0
    open_ports_cnt = len(report.get("open_ports", [])) if report else 0
    overall_risk = risk["overall_rating"] if risk else "—"

    k1, k2, k3, k4 = st.columns(4)
    for col, val, lbl, icon in (
        (k1, str(total_findings), "Total findings", "🗂️"),
        (k2, str(open_ports_cnt), "Open ports", "🔌"),
        (k3, "5", "Assessment modules", "🧩"),
        (k4, overall_risk, "Overall risk rating", "🌐"),
    ):
        col.markdown(
            f"""
            <div class="fv-card">
              <div style="display:flex;align-items:center;gap:12px;">
                <div style="font-size:1.5rem;opacity:0.85;">{icon}</div>
                <div>
                  <div class="fv-kpi-val">{html.escape(val)}</div>
                  <div class="fv-kpi-lbl">{html.escape(lbl)}</div>
                </div>
              </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    c_sev, c_mod, c_act = st.columns([1.2, 1.3, 1.1])

    with c_sev:
        st.markdown('<div class="fv-card">', unsafe_allow_html=True)
        st.markdown('<div class="fv-section-title">Finding severity distribution</div>', unsafe_allow_html=True)
        counts = risk["severity_counts"] if risk else {"critical": 0, "high": 0, "medium": 0, "low": 0, "informational": 0}
        sev_df = pd.DataFrame(
            [
                {"Severity": "Critical", "Count": counts.get("critical", 0), "Order": 1},
                {"Severity": "High", "Count": counts.get("high", 0), "Order": 2},
                {"Severity": "Medium", "Count": counts.get("medium", 0), "Order": 3},
                {"Severity": "Low", "Count": counts.get("low", 0), "Order": 4},
                {"Severity": "Informational", "Count": counts.get("informational", 0), "Order": 5},
            ]
        )
        color_scale = alt.Scale(
            domain=["Critical", "High", "Medium", "Low", "Informational"],
            range=["#EF4444", "#F97316", "#EAB308", "#3B82F6", "#64748B"],
        )
        chart_sev = (
            alt.Chart(sev_df)
            .mark_bar(cornerRadius=4, height=34)
            .encode(
                x=alt.X("Count:Q", title="Number of findings", axis=alt.Axis(gridColor="#263447", labelColor="#94A3B8", titleColor="#94A3B8")),
                color=alt.Color("Severity:N", scale=color_scale, legend=alt.Legend(orient="bottom", labelColor="#CBD5E1", title=None)),
                order=alt.Order("Order:Q"),
                tooltip=["Severity", "Count"],
            )
            .properties(height=155, background="transparent")
            .configure_view(strokeWidth=0)
        )
        st.altair_chart(chart_sev, use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with c_mod:
        st.markdown('<div class="fv-card">', unsafe_allow_html=True)
        st.markdown('<div class="fv-section-title">Findings by module</div>', unsafe_allow_html=True)
        mod_map = {"reconnaissance": "Reconnaissance", "network": "Network", "http_security": "HTTP", "tls": "TLS", "vulnerabilities": "Vulnerabilities"}
        mod_counts = {label: 0 for label in mod_map.values()}
        if risk:
            for item in risk["findings"]:
                lbl = mod_map.get(item["module"], item["module"].title())
                mod_counts[lbl] = mod_counts.get(lbl, 0) + 1
        mod_df = pd.DataFrame([{"Module": k, "Findings": v} for k, v in mod_counts.items()])
        chart_mod = (
            alt.Chart(mod_df)
            .mark_bar(color="#14B8A6", cornerRadiusTopRight=4, cornerRadiusBottomRight=4, height=18)
            .encode(
                x=alt.X("Findings:Q", axis=alt.Axis(gridColor="#263447", labelColor="#94A3B8", titleColor="#94A3B8")),
                y=alt.Y("Module:N", sort=list(mod_map.values()), title=None, axis=alt.Axis(labelColor="#CBD5E1")),
                tooltip=["Module", "Findings"],
            )
            .properties(height=175, background="transparent")
            .configure_view(strokeWidth=0)
        )
        st.altair_chart(chart_mod, use_container_width=True)
        st.markdown("</div>", unsafe_allow_html=True)

    with c_act:
        st.markdown('<div class="fv-card">', unsafe_allow_html=True)
        st.markdown('<div class="fv-section-title">Recent scan activity</div>', unsafe_allow_html=True)
        if scan_history:
            items_html = []
            for s in scan_history[:5]:
                dot_c = "#22C55E" if s["status"] == "completed" else "#94A3B8"
                ts = str(s["created_at"])[:16].replace("T", " ")
                items_html.append(
                    f"<div class='fv-timeline-item'>"
                    f"<span style='color:{dot_c};font-size:0.75rem;margin-top:2px;'>●</span>"
                    f"<div><div style='color:#94A3B8;font-size:0.76rem;'>{html.escape(ts)}</div>"
                    f"<div style='color:#E2E8F0;'>{html.escape(s['target_url'])}</div></div></div>"
                )
            st.markdown("".join(items_html), unsafe_allow_html=True)
        else:
            st.info("No scan activity recorded yet.")
        st.markdown("</div>", unsafe_allow_html=True)

    b_left, b_right = st.columns([1.45, 1.0])

    with b_left:
        st.markdown('<div class="fv-card">', unsafe_allow_html=True)
        st.markdown('<div class="fv-section-title">Recent assessments</div>', unsafe_allow_html=True)
        if scan_history:
            rows = []
            for s in scan_history[:6]:
                ts = str(s["created_at"])[:16].replace("T", " ")
                dur = f"{s.get('duration_seconds', '—')}s" if s.get("duration_seconds") is not None else "—"
                risk_html = _severity_badge(s.get("overall_risk", "Informational"))
                rows.append(
                    f"<tr>"
                    f"<td>🌐 {html.escape(s['target_url'])}</td>"
                    f"<td>{html.escape(ts)}</td>"
                    f"<td>{html.escape(dur)}</td>"
                    f"<td><span class='fv-badge fv-completed'>{html.escape(s['status'].title())}</span></td>"
                    f"<td>{s['findings_count']}</td>"
                    f"<td>{risk_html}</td>"
                    f"</tr>"
                )
            table_html = (
                "<table class='fv-tbl'>"
                "<thead><tr><th>Target</th><th>Started</th><th>Duration</th><th>Status</th><th>Findings</th><th>Risk</th></tr></thead>"
                f"<tbody>{''.join(rows)}</tbody></table>"
            )
            st.markdown(table_html, unsafe_allow_html=True)
        else:
            st.info("Run your first assessment above to populate scan history.")
        st.markdown("</div>", unsafe_allow_html=True)

    with b_right:
        st.markdown('<div class="fv-card">', unsafe_allow_html=True)
        st.markdown('<div class="fv-section-title">Latest assessment</div>', unsafe_allow_html=True)
        if report:
            ips = ", ".join(report.get("resolved_ips") or ["—"])
            techs = report.get("technologies") or ["None detected"]
            tech_chips = "".join(f"<span class='fv-tech-chip'>{html.escape(t)}</span>" for t in techs)
            counts = risk["severity_counts"]
            breakdown = (
                f"{risk['total_findings']} "
                f"({counts.get('high', 0)} High, {counts.get('medium', 0)} Med, {counts.get('low', 0)} Low)"
            )
            st.markdown(
                f"""
                <div class="fv-kv-row"><span class="fv-kv-key">Target</span><span>{html.escape(report['target_url'])}</span></div>
                <div class="fv-kv-row"><span class="fv-kv-key">Resolved IP</span><span>{html.escape(ips)}</span></div>
                <div class="fv-kv-row"><span class="fv-kv-key">Technologies</span><span>{tech_chips}</span></div>
                <div class="fv-kv-row"><span class="fv-kv-key">Scan status</span><span class="fv-badge fv-completed">Completed</span></div>
                <div class="fv-kv-row"><span class="fv-kv-key">Findings</span><span>{html.escape(breakdown)}</span></div>
                """,
                unsafe_allow_html=True,
            )
            if report.get("scan_id"):
                st.markdown("<div style='height:0.65rem;'></div>", unsafe_allow_html=True)
                sid = int(report["scan_id"])
                e1, e2, e3 = st.columns(3)
                e1.download_button("{ } JSON", data=client.download_report(sid, "json"), file_name=f"forgevulner_scan_{sid}.json", mime="application/json", use_container_width=True)
                e2.download_button("📄 HTML", data=client.download_report(sid, "html"), file_name=f"forgevulner_scan_{sid}.html", mime="text/html", use_container_width=True)
                e3.download_button("⬇ PDF", data=client.download_report(sid, "pdf"), file_name=f"forgevulner_scan_{sid}.pdf", mime="application/pdf", use_container_width=True)
        else:
            st.info("No assessment loaded yet.")
        st.markdown("</div>", unsafe_allow_html=True)


report_state = st.session_state.get("latest_report")

if active_page == "Overview":
    _render_overview(report_state)
elif active_page == "New Assessment":
    st.markdown("## New assessment")
    st.caption("Validate target scope and launch an authorized assessment")
    _render_assessment_launcher()
elif active_page == "Scan History":
    st.markdown("## Scan history")
    if scan_history:
        st.dataframe(pd.DataFrame(scan_history), use_container_width=True)
        selected_id = st.selectbox("Load scan into Overview / Findings", options=[s["scan_id"] for s in scan_history])
        if st.button("Load Selected Scan", type="primary"):
            st.session_state["latest_report"] = client.get_scan(int(selected_id))
            st.success(f"Loaded scan #{selected_id}. Switch to Overview, Findings, or Reports.")
    else:
        st.info("No scans recorded yet.")
elif active_page == "Findings":
    st.markdown("## Findings")
    if not report_state:
        st.info("Run an assessment or load a scan from Scan History.")
    else:
        findings = report_state["risk_summary"]["findings"]
        sev_filter = st.multiselect("Filter by severity", ["critical", "high", "medium", "low", "informational"], default=["critical", "high", "medium", "low", "informational"])
        for idx, f in enumerate(findings, start=1):
            if f["severity"] not in sev_filter:
                continue
            manual = " | ⚠️ Manual Validation Required" if f["requires_manual_validation"] else ""
            with st.expander(f"{idx}. [{f['severity'].upper()}] {f['title']} (CVSS {f['cvss_score']}){manual}"):
                st.write(f"**Module:** `{f['module']}` | **Category:** {f['category']}")
                st.write(f"**Evidence:** {f['evidence']}")
                st.write(f"**Business Impact:** {f['business_impact']}")
                st.write(f"**Remediation:** {f['remediation']}")
elif active_page == "Reports":
    st.markdown("## Reports")
    if not report_state or not report_state.get("scan_id"):
        st.info("Run or load a scan first to export reports.")
    else:
        sid = int(report_state["scan_id"])
        st.write(f"**Target:** {report_state['target_url']} | **Overall Risk:** {report_state['risk_summary']['overall_rating']}")
        st.write(report_state["executive_summary"])
        c1, c2, c3 = st.columns(3)
        c1.download_button("Download JSON", data=client.download_report(sid, "json"), file_name=f"forgevulner_scan_{sid}.json", mime="application/json", use_container_width=True)
        c2.download_button("Download HTML", data=client.download_report(sid, "html"), file_name=f"forgevulner_scan_{sid}.html", mime="text/html", use_container_width=True)
        c3.download_button("Download PDF", data=client.download_report(sid, "pdf"), file_name=f"forgevulner_scan_{sid}.pdf", mime="application/pdf", use_container_width=True)
elif active_page == "Audit Log":
    st.markdown("## Security audit log")
    st.caption("Immutable target authorization and scope validation trail")
    if backend_ok:
        events = client.list_audit_events()
        if events:
            st.dataframe(pd.DataFrame(events), use_container_width=True)
        else:
            st.info("No audit events logged yet.")
    else:
        st.error("Backend API offline.")
elif active_page == "Settings":
    st.markdown("## Platform settings")
    if health_data:
        st.json(health_data)
    st.info("To authorize additional local lab targets (e.g., VMs or Docker networks), copy `.env.example` to `.env`, set `SCAN_MODE=allowlist`, and list them in `AUTHORIZED_TARGETS`.")
