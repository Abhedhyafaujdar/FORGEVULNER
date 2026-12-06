from __future__ import annotations

import socket
from concurrent.futures import ThreadPoolExecutor

from pydantic import BaseModel, Field

from backend.app.core.authorization import TargetAuthorizer
from scanner.models import Confidence, Finding, Severity

DEFAULT_COMMON_PORTS: list[int] = [
    21, 22, 25, 53, 80, 443, 3000, 3306, 5432, 6379, 8000, 8080, 8443, 9000
]

_SENSITIVE_PORTS: dict[int, str] = {
    21: "FTP",
    22: "SSH",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
}


class PortInfo(BaseModel):
    """Information about a discovered open TCP port."""

    port: int
    protocol: str = "tcp"
    state: str = "open"
    service: str = "unknown"
    version: str | None = None


class PortScanResult(BaseModel):
    """Aggregated Module B port scan output."""

    target: str
    resolved_ip: str
    ports_scanned: int
    open_ports: list[PortInfo] = Field(default_factory=list)
    scanner_used: str = "python_socket"
    nmap_available: bool = False
    findings: list[Finding] = Field(default_factory=list)


def _guess_service(port: int) -> str:
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return _SENSITIVE_PORTS.get(port, "unknown").lower()


def _check_tcp_port(ip: str, port: int, timeout: float) -> PortInfo | None:
    try:
        with socket.create_connection((ip, port), timeout=timeout):
            return PortInfo(port=port, service=_guess_service(port))
    except OSError:
        return None


class TcpPortScanner:
    """Authorized TCP connect port scanner with optional Nmap enrichment."""

    def __init__(self, authorizer: TargetAuthorizer, timeout: float = 1.0) -> None:
        self._authorizer = authorizer
        self._timeout = timeout

    def scan(
        self,
        target: str,
        ports: list[int] | None = None,
        explicit_authorization: bool = False,
        use_nmap: bool = False,
    ) -> PortScanResult:
        """Scan specified TCP ports on an authorized target."""
        validation = self._authorizer.assert_authorized(
            target, explicit_authorization=explicit_authorization
        )
        resolved_ip = validation.resolved_ips[0]
        target_ports = sorted({p for p in (ports or DEFAULT_COMMON_PORTS) if 1 <= p <= 65535})

        from scanner.network.nmap_adapter import is_nmap_available, run_nmap_scan

        nmap_ready = is_nmap_available()
        open_ports: list[PortInfo] = []
        scanner_used = "python_socket"

        if use_nmap and nmap_ready:
            nmap_results = run_nmap_scan(resolved_ip, target_ports)
            if nmap_results is not None:
                open_ports = nmap_results
                scanner_used = "nmap"

        if scanner_used == "python_socket":
            with ThreadPoolExecutor(max_workers=10) as executor:
                results = list(
                    executor.map(
                        lambda p: _check_tcp_port(resolved_ip, p, self._timeout),
                        target_ports,
                    )
                )
            open_ports = [r for r in results if r is not None]

        findings: list[Finding] = []
        for port_info in open_ports:
            if port_info.port in _SENSITIVE_PORTS:
                svc_label = _SENSITIVE_PORTS[port_info.port]
                findings.append(
                    Finding(
                        module="network",
                        category="Exposed Service",
                        title=f"Exposed {svc_label} Service on Port {port_info.port}",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        evidence=f"TCP port {port_info.port} ({port_info.service}) is open.",
                        remediation=(
                            f"Restrict access to {svc_label} (port {port_info.port}) using "
                            "firewall rules or bind it strictly to internal interfaces."
                        ),
                    )
                )

        return PortScanResult(
            target=validation.normalized_url or target,
            resolved_ip=resolved_ip,
            ports_scanned=len(target_ports),
            open_ports=open_ports,
            scanner_used=scanner_used,
            nmap_available=nmap_ready,
            findings=findings,
        )
