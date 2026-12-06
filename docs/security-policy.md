# FORGEVULNER Security & Responsible Assessment Policy

1. **Authorized Targets Only**: Never run FORGEVULNER against systems you do not own or lack explicit written authorization to assess.
2. **Safe Default Scope**: By default (`SCAN_MODE=local_only`), FORGEVULNER permits only loopback laboratory targets (`localhost`, `127.0.0.1`, `::1`).
3. **No Destructive Testing or Autonomous Exploitation**: Assessment modules perform passive inspection and non-destructive, rate-limited verification only. Credential theft, persistence, denial-of-service, and destructive payloads are strictly prohibited.
4. **Auditability**: Target validation decisions and scan lifecycle events are recorded in `logs/audit.log` and the `audit_events` SQLite table.
