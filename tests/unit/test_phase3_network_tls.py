import socket
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from backend.app.core.authorization import TargetAuthorizer
from backend.app.core.config import ScanMode, Settings
from scanner.network.nmap_adapter import parse_nmap_xml
from scanner.network.port_scanner import TcpPortScanner
from scanner.tls.analyzer import parse_certificate_der


def test_parse_nmap_xml_extracts_open_ports_and_versions() -> None:
    sample_xml = """<?xml version="1.0"?>
    <nmaprun>
      <host>
        <ports>
          <port protocol="tcp" portid="80">
            <state state="open"/>
            <service name="http" product="nginx" version="1.24.0"/>
          </port>
          <port protocol="tcp" portid="22">
            <state state="closed"/>
            <service name="ssh"/>
          </port>
        </ports>
      </host>
    </nmaprun>
    """
    ports = parse_nmap_xml(sample_xml)
    assert len(ports) == 1
    assert ports[0].port == 80
    assert ports[0].service == "http"
    assert ports[0].version == "nginx 1.24.0"


def test_tcp_port_scanner_detects_ephemeral_local_listener() -> None:
    settings = Settings(scan_mode=ScanMode.LOCAL_ONLY)
    authorizer = TargetAuthorizer(settings, resolver=lambda _h, _p: ["127.0.0.1"])
    scanner = TcpPortScanner(authorizer, timeout=0.5)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = srv.getsockname()[1]

        result = scanner.scan("http://127.0.0.1", ports=[open_port])
        assert result.ports_scanned == 1
        assert len(result.open_ports) == 1
        assert result.open_ports[0].port == open_port


def test_parse_certificate_der_extracts_subject_san_and_key_bits() -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=90))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName("localhost")]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    der_bytes = cert.public_bytes(serialization.Encoding.DER)

    info = parse_certificate_der(der_bytes, now=now)
    assert "CN=localhost" in info.subject
    assert info.public_key_algorithm == "RSA"
    assert info.public_key_bits == 2048
    assert info.is_expired is False
    assert 89 <= info.days_until_expiry <= 90
    assert info.subject_alt_names == ["localhost"]
