# FORGEVULNER Assessment Methodology

1. **Scope & Authorization Gate:** Every target is normalized, resolved via DNS, and checked against `TargetAuthorizer` before any network traffic is sent.
2. **Reconnaissance (Module A):** Passive DNS record enumeration and HTTP banner/HTML technology fingerprinting.
3. **Network Discovery (Module B):** Non-privileged TCP connect port scanning with optional Nmap `-sT -sV` enrichment.
4. **HTTP & TLS Posture (Modules C & D):** Evaluation of security headers, cookie flags, TLS protocol versions, cipher suites, and X.509 certificate validity.
5. **Controlled Vulnerability Assessment (Module E):** Passive response inspection first, followed by optional benign canary reflection probes. Findings with unreliable automated confirmation are marked `requires_manual_validation=True`.
6. **Risk Scoring & Reporting (Modules F & G):** CVSS v3.1 base-score mapping, business impact assignment, and export to JSON, auto-escaped HTML, and PDF.
