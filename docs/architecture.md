# FORGEVULNER Architecture

## Overview

FORGEVULNER separates control-plane orchestration, pure security assessment modules, report serialization, and visualization into cleanly decoupled layers:

1. **Control Plane (`backend/app/`)**: FastAPI API, Pydantic configuration and schemas, SQLite persistence via SQLAlchemy, audit logging, and strict target authorization (`TargetAuthorizer`).
2. **Assessment Modules (`scanner/`)**: Pure Python assessment engines (Reconnaissance, Network/Port Scanning, HTTP Security, TLS/SSL, and Controlled Vulnerability Assessment) isolated from HTTP framework internals.
3. **Reporting (`reporting/`)**: Canonical JSON report schema driving auto-escaped HTML and ReportLab PDF exports.
4. **Dashboard (`dashboard/`)**: Streamlit client communicating exclusively with the FastAPI backend over HTTP.

## Security Boundaries

- Every target passes through `TargetAuthorizer` before any scan traffic is dispatched.
- `local_only` mode (the default) restricts assessment to `localhost`, `127.0.0.0/8`, and `::1`.
- `allowlist` mode additionally requires `explicit_authorization=True` and a match against `AUTHORIZED_TARGETS`.
- Link-local/metadata (`169.254.0.0/16`, `fe80::/10`), multicast, and unspecified addresses are blocked to prevent Server-Side Request Forgery (SSRF).
