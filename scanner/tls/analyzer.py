from __future__ import annotations

import socket
import ssl
from datetime import UTC, datetime

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from pydantic import BaseModel, Field

from backend.app.core.authorization import TargetAuthorizer
from scanner.models import Confidence, Finding, Severity


class CertificateInfo(BaseModel):
    """Parsed X.509 certificate metadata."""

    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    days_until_expiry: int
    is_expired: bool
    public_key_algorithm: str
    public_key_bits: int | None = None
    subject_alt_names: list[str] = Field(default_factory=list)


class TlsAnalysisResult(BaseModel):
    """Aggregated Module D SSL/TLS posture output."""

    target: str
    hostname: str
    port: int
    tls_version: str | None = None
    cipher_suite: str | None = None
    chain_trusted: bool = False
    certificate: CertificateInfo | None = None
    findings: list[Finding] = Field(default_factory=list)


def _extract_public_key_info(cert: x509.Certificate) -> tuple[str, int | None]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"EC ({pub.curve.name})", pub.key_size
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448
    return type(pub).__name__, None


def parse_certificate_der(der_bytes: bytes, now: datetime | None = None) -> CertificateInfo:
    """Parse DER-encoded X.509 certificate bytes into CertificateInfo."""
    cert = x509.load_der_x509_certificate(der_bytes)
    ref_now = now or datetime.now(UTC)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    days_left = (not_after - ref_now).days

    algo, key_bits = _extract_public_key_info(cert)
    sans: list[str] = []
    try:
        san_ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = [str(name) for name in san_ext.value.get_values_for_type(x509.DNSName)]
    except x509.ExtensionNotFound:
        pass

    return CertificateInfo(
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        not_before=not_before,
        not_after=not_after,
        days_until_expiry=days_left,
        is_expired=ref_now > not_after,
        public_key_algorithm=algo,
        public_key_bits=key_bits,
        subject_alt_names=sans,
    )


class TlsAnalyzer:
    """Analyzes TLS protocol version, cipher suite, and X.509 certificate posture."""

    def __init__(self, authorizer: TargetAuthorizer, timeout: float = 5.0) -> None:
        self._authorizer = authorizer
        self._timeout = timeout

    def _handshake(
        self, hostname: str, port: int, verify: bool
    ) -> tuple[str | None, str | None, bytes | None]:
        ctx = ssl.create_default_context() if verify else ssl._create_unverified_context()
        with socket.create_connection((hostname, port), timeout=self._timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cipher = ssock.cipher()
                cipher_name = cipher[0] if cipher else None
                return ssock.version(), cipher_name, ssock.getpeercert(binary_form=True)

    def analyze(
        self,
        target: str,
        port: int | None = None,
        explicit_authorization: bool = False,
    ) -> TlsAnalysisResult:
        """Inspect TLS configuration and certificate metadata for an authorized target."""
        validation = self._authorizer.assert_authorized(
            target, explicit_authorization=explicit_authorization
        )
        assert validation.hostname is not None
        target_port = port or (validation.port if validation.port != 80 else 443)

        chain_trusted = True
        try:
            tls_version, cipher_suite, der_bytes = self._handshake(
                validation.hostname, target_port, verify=True
            )
        except ssl.SSLCertVerificationError:
            chain_trusted = False
            tls_version, cipher_suite, der_bytes = self._handshake(
                validation.hostname, target_port, verify=False
            )

        cert_info = parse_certificate_der(der_bytes) if der_bytes else None
        findings: list[Finding] = []

        if not chain_trusted:
            findings.append(
                Finding(
                    module="tls",
                    category="Cryptographic Configuration",
                    title="Untrusted or Self-Signed TLS Certificate",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.CONFIRMED,
                    evidence=(
                        f"TLS certificate verification failed for "
                        f"{validation.hostname}:{target_port}."
                    ),
                    remediation=(
                        "Install a valid certificate issued by a trusted Certificate Authority."
                    ),
                )
            )

        if tls_version in {"TLSv1", "TLSv1.1", "SSLv3", "SSLv2"}:
            findings.append(
                Finding(
                    module="tls",
                    category="Cryptographic Configuration",
                    title=f"Deprecated Protocol Negotiated ({tls_version})",
                    severity=Severity.HIGH,
                    confidence=Confidence.CONFIRMED,
                    evidence=f"Server negotiated {tls_version} with cipher {cipher_suite}.",
                    remediation="Disable TLS 1.0/1.1 and enforce TLS 1.2 or TLS 1.3.",
                )
            )

        if cert_info is not None:
            if cert_info.is_expired:
                findings.append(
                    Finding(
                        module="tls",
                        category="Certificate Management",
                        title="Expired TLS Certificate",
                        severity=Severity.HIGH,
                        confidence=Confidence.CONFIRMED,
                        evidence=f"Certificate expired on {cert_info.not_after.isoformat()}.",
                        remediation="Renew and deploy a valid TLS certificate immediately.",
                    )
                )
            elif cert_info.days_until_expiry <= 30:
                findings.append(
                    Finding(
                        module="tls",
                        category="Certificate Management",
                        title="TLS Certificate Expiring Soon",
                        severity=Severity.LOW,
                        confidence=Confidence.CONFIRMED,
                        evidence=f"Certificate expires in {cert_info.days_until_expiry} days.",
                        remediation="Schedule certificate renewal before expiration.",
                    )
                )

            if (
                cert_info.public_key_algorithm == "RSA"
                and cert_info.public_key_bits is not None
                and cert_info.public_key_bits < 2048
            ):
                findings.append(
                    Finding(
                        module="tls",
                        category="Cryptographic Configuration",
                        title="Weak RSA Public Key Size",
                        severity=Severity.MEDIUM,
                        confidence=Confidence.CONFIRMED,
                        evidence=f"RSA key size is {cert_info.public_key_bits} bits (< 2048).",
                        remediation="Use at least a 2048-bit RSA key or ECDSA P-256.",
                    )
                )

        return TlsAnalysisResult(
            target=validation.normalized_url or target,
            hostname=validation.hostname,
            port=target_port,
            tls_version=tls_version,
            cipher_suite=cipher_suite,
            chain_trusted=chain_trusted,
            certificate=cert_info,
            findings=findings,
        )
