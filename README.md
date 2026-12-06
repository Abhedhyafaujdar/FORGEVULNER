# FORGEVULNER

**Automated Web Application Security Assessment & Penetration Testing Framework**

FORGEVULNER is an educational, authorized security assessment platform built with **FastAPI**, **SQLite**, **Streamlit**, and modular Python security analyzers. It evaluates the security posture of explicitly authorized web applications and local laboratory environments (such as OWASP Juice Shop) and produces evidence-based **JSON**, **HTML**, and **PDF** reports.

> **Responsible Use Notice:** FORGEVULNER is strictly for authorized security assessments and educational laboratories. By default (`SCAN_MODE=local_only`), it permits only loopback targets (`localhost`, `127.0.0.1`, `::1`).

---

## Architecture

```mermaid
flowchart LR
    UI["Streamlit Dashboard (Module H)"] -->|HTTP REST| API["FastAPI Control Plane"]
    API --> AUTH["TargetAuthorizer (SSRF & Scope Guard)"]
    AUTH --> ORCH["Assessment Pipeline"]
    ORCH --> A["Module A: Recon (DNS & Tech)"]
    ORCH --> B["Module B: Port Scanner (Socket / Nmap)"]
    ORCH --> C["Module C: HTTP Security (Headers & Cookies)"]
    ORCH --> D["Module D: SSL/TLS Analyzer"]
    ORCH --> E["Module E: Passive & Safe Vuln Checks"]
    A & B & C & D & E --> F["Module F: Risk Engine (CVSS v3.1)"]
    F --> DB[("SQLite + Audit Log")]
    F --> G["Module G: JSON / HTML / PDF Reports"]
```

- **Control Plane (`backend/app/`):** FastAPI REST API, Pydantic-settings configuration, SQLite persistence (`SQLAlchemy`), audit logging (`logs/audit.log`), and [`TargetAuthorizer`](backend/app/core/authorization.py) SSRF/scope guard.
- **Assessment Modules (`scanner/`):**
  - **Module A (`scanner/reconnaissance/`):** Domain validation, DNS record analysis (`dnspython`), banner inspection, and technology fingerprinting (`BeautifulSoup4`).
  - **Module B (`scanner/network/`):** Concurrent Python TCP connect scanner with optional Nmap XML integration.
  - **Module C (`scanner/http/`):** HTTP security header analysis (`CSP`, `X-Frame-Options`, `HSTS`, `X-Content-Type-Options`, `Referrer-Policy`) and `Set-Cookie` attribute checks (`HttpOnly`, `Secure`, `SameSite`).
  - **Module D (`scanner/tls/`):** TLS protocol version, cipher suite, and X.509 certificate inspection (`ssl` + `cryptography`).
  - **Module E (`scanner/vulnerabilities/`):** Passive-first detection (stack traces, directory listings, SQL error signatures, cleartext login forms, IDOR indicators) and optional benign canary reflection probes requiring manual validation.
- **Risk & Reporting (`backend/app/services/risk_engine.py`, `reporting/`):**
  - **Module F:** CVSS-based scoring, severity distribution, and business impact mapping.
  - **Module G:** Canonical JSON, auto-escaped Jinja2 HTML, and ReportLab PDF exports.
- **Dashboard (`dashboard/`):**
  - **Module H:** Streamlit security dashboard communicating with FastAPI over HTTP.

---

## Installation (Windows / PowerShell)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Copy `.env.example` to `.env` if you want to customize scope (`SCAN_MODE=allowlist` + `AUTHORIZED_TARGETS`).

---

## Running the Platform

1. **Start the FastAPI Backend:**
   ```powershell
   .\.venv\Scripts\uvicorn.exe backend.app.main:app --reload
   ```
   - API Overview: `http://127.0.0.1:8000/`
   - Swagger UI: `http://127.0.0.1:8000/docs`
   - Health Check: `http://127.0.0.1:8000/api/v1/health`

2. **Start the Streamlit Dashboard:**
   ```powershell
   .\.venv\Scripts\streamlit.exe run dashboard/app.py
   ```
   Open `http://localhost:8501` in your browser, enter an authorized local target (e.g., `http://127.0.0.1:8000` or a local OWASP Juice Shop instance at `http://127.0.0.1:3000`), and click **Run Scan**.

---

## Key API Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/api/v1/health` | Service and SQLite health check |
| `POST` | `/api/v1/targets/validate` | Verify target scope and authorization policy |
| `POST` | `/api/v1/recon/analyze` | Run Module A reconnaissance |
| `POST` | `/api/v1/network/scan` | Run Module B TCP port scan |
| `POST` | `/api/v1/http/analyze` | Run Module C HTTP header & cookie analysis |
| `POST` | `/api/v1/tls/analyze` | Run Module D SSL/TLS & X.509 analysis |
| `POST` | `/api/v1/vulnerabilities/assess` | Run Module E passive/controlled assessment |
| `POST` | `/api/v1/scans/run` | Run full assessment (Modules A–F) & persist to SQLite |
| `GET` | `/api/v1/scans` | List recent scans |
| `GET` | `/api/v1/scans/{scan_id}` | Retrieve full `ScanReport` JSON |
| `POST` | `/api/v1/scans/{scan_id}/cancel` | Mark a scan as canceled |
| `GET` | `/api/v1/scans/{scan_id}/export` | Export report (`?format=json|html|pdf`) |

---

## Sample Reports

Sample reports generated from a live scan against an isolated local laboratory HTTP target are included in `docs/sample_reports/`:

- [`sample_report.json`](docs/sample_reports/sample_report.json)
- [`sample_report.html`](docs/sample_reports/sample_report.html)
- [`sample_report.pdf`](docs/sample_reports/sample_report.pdf)

---

## Running Tests & Linter

```powershell
.\.venv\Scripts\python.exe -m pytest -v
.\.venv\Scripts\python.exe -m ruff check .
```

---

## Known Limitations

- **Nmap:** Requires the `nmap` binary on `PATH` for Nmap service-version enrichment; otherwise falls back to pure-Python TCP connect scanning.
- **SPA Rendering:** Module A & E inspect HTTP responses and static HTML; dynamic client-side-only routes in SPAs are not executed in a headless browser yet.
- **Manual Validation:** Automated heuristics in Module E intentionally flag potential Reflected XSS, SQLi indicators, and IDOR patterns as requiring manual verification rather than claiming confirmed exploitation.
