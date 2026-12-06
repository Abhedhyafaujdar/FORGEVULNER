from __future__ import annotations

import sys
from pathlib import Path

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
)

st.title("🛡️ FORGEVULNER — Web Application Security Assessment")
st.caption("Authorized Educational Penetration Testing & Posture Assessment Platform")

client = ForgevulnerApiClient()

with st.sidebar:
    st.header("Assessment Control")
    try:
        health = client.health()
        st.success(f"Backend: {health['status'].upper()} ({health['scan_mode']})")
    except requests.RequestException:
        st.error("Backend API unreachable. Start FastAPI on port 8000.")

    target_input = st.text_input("Target URL", value="http://127.0.0.1:8000")
    explicit_auth = st.checkbox("I confirm explicit authorization for this target", value=False)
    active_probes = st.checkbox("Enable benign reflection probes (Module E)", value=False)

    col_val, col_run = st.columns(2)
    validate_clicked = col_val.button("Validate Scope", use_container_width=True)
    run_clicked = col_run.button("Run Scan", type="primary", use_container_width=True)

if validate_clicked:
    try:
        res = client.validate_target(target_input, explicit_authorization=explicit_auth)
        val = res["validation"]
        if val["authorized"]:
            st.success(f"Authorized: {val['reason']}")
        else:
            st.error(f"Rejected: {val['reason']}")
    except requests.RequestException as exc:
        st.error(f"Validation request failed: {exc}")

if run_clicked:
    with st.spinner("Running Modules A–F..."):
        try:
            report = client.run_full_scan(
                target_input,
                explicit_authorization=explicit_auth,
                enable_active_probes=active_probes,
            )
            st.session_state["latest_report"] = report
        except requests.HTTPError as exc:
            detail = exc.response.json().get("detail", str(exc)) if exc.response else str(exc)
            st.error(f"Scan blocked or failed: {detail}")
        except requests.RequestException as exc:
            st.error(f"Connection error: {exc}")

report = st.session_state.get("latest_report")
if report:
    risk = report["risk_summary"]
    st.subheader(f"Target Overview: {report['target_url']}")
    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Overall Risk", risk["overall_rating"])
    m2.metric("Max CVSS", f"{risk['max_cvss_score']:.1f}")
    m3.metric("Total Findings", risk["total_findings"])
    m4.metric("Open Ports", len(report.get("open_ports", [])))

    c1, c2 = st.columns(2)
    with c1:
        st.markdown("### Severity Distribution")
        sev_df = pd.DataFrame(
            [{"Severity": k.title(), "Count": v} for k, v in risk["severity_counts"].items()]
        )
        st.bar_chart(sev_df.set_index("Severity"))

    with c2:
        st.markdown("### Open Ports & Technologies")
        st.write("**Technologies:**", ", ".join(report.get("technologies") or ["None detected"]))
        if report.get("open_ports"):
            st.dataframe(pd.DataFrame(report["open_ports"]), use_container_width=True)
        else:
            st.info("No open ports detected in scanned range.")

    st.markdown("### Detailed Findings")
    for idx, f in enumerate(risk["findings"], start=1):
        badge = f["severity"].upper()
        manual = " | ⚠️ Manual Validation Required" if f["requires_manual_validation"] else ""
        with st.expander(f"{idx}. [{badge}] {f['title']} (CVSS {f['cvss_score']}){manual}"):
            st.write(f"**Module:** `{f['module']}` | **Category:** {f['category']}")
            st.write(f"**Evidence:** {f['evidence']}")
            st.write(f"**Business Impact:** {f['business_impact']}")
            st.write(f"**Remediation:** {f['remediation']}")

    if report.get("scan_id"):
        st.markdown("### Export Report")
        d1, d2, d3 = st.columns(3)
        scan_id = report["scan_id"]
        d1.download_button(
            "Download JSON",
            data=client.download_report(scan_id, "json"),
            file_name=f"forgevulner_scan_{scan_id}.json",
            mime="application/json",
            use_container_width=True,
        )
        d2.download_button(
            "Download HTML",
            data=client.download_report(scan_id, "html"),
            file_name=f"forgevulner_scan_{scan_id}.html",
            mime="text/html",
            use_container_width=True,
        )
        d3.download_button(
            "Download PDF",
            data=client.download_report(scan_id, "pdf"),
            file_name=f"forgevulner_scan_{scan_id}.pdf",
            mime="application/pdf",
            use_container_width=True,
        )

st.markdown("---")
st.markdown("### Recent Scan History")
try:
    history = client.list_scans()
    if history:
        st.dataframe(pd.DataFrame(history), use_container_width=True)
        scan_ids = [item["scan_id"] for item in history]
        selected_id = st.selectbox("Inspect Saved Scan ID", options=scan_ids)
        if st.button("Load Selected Scan"):
            st.session_state["latest_report"] = client.get_scan(int(selected_id))
            st.rerun()
    else:
        st.info("No scans recorded yet. Run an assessment from the sidebar.")
except requests.RequestException:
    st.caption("Scan history unavailable while backend is offline.")
