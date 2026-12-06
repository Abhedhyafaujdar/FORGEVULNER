from __future__ import annotations

import shutil
import subprocess
import xml.etree.ElementTree as ET

from scanner.network.port_scanner import PortInfo


def is_nmap_available() -> bool:
    """Return True if the nmap binary is available on PATH."""
    return shutil.which("nmap") is not None


def parse_nmap_xml(xml_text: str) -> list[PortInfo]:
    """Parse Nmap XML output (-oX -) into structured PortInfo objects."""
    root = ET.fromstring(xml_text)
    open_ports: list[PortInfo] = []

    for port_elem in root.findall(".//port"):
        state_elem = port_elem.find("state")
        if state_elem is None or state_elem.get("state") != "open":
            continue

        port_id = int(port_elem.get("portid", "0"))
        protocol = port_elem.get("protocol", "tcp")
        service_elem = port_elem.find("service")
        service_name = "unknown"
        version_str: str | None = None

        if service_elem is not None:
            service_name = service_elem.get("name", "unknown")
            parts = [
                p
                for p in (service_elem.get("product"), service_elem.get("version"))
                if p
            ]
            if parts:
                version_str = " ".join(parts)

        open_ports.append(
            PortInfo(
                port=port_id,
                protocol=protocol,
                state="open",
                service=service_name,
                version=version_str,
            )
        )

    return open_ports


def run_nmap_scan(
    ip: str,
    ports: list[int],
    timeout: float = 30.0,
) -> list[PortInfo] | None:
    """Execute a non-privileged Nmap TCP connect + version scan safely."""
    if not is_nmap_available() or not ports:
        return None

    port_arg = ",".join(str(p) for p in ports)
    cmd = ["nmap", "-sT", "-sV", "-Pn", "-p", port_arg, "-oX", "-", ip]
    try:
        completed = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if completed.returncode != 0 or not completed.stdout.strip():
            return None
        return parse_nmap_xml(completed.stdout)
    except (OSError, subprocess.SubprocessError, ET.ParseError):
        return None
