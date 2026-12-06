from __future__ import annotations

import ipaddress

import dns.exception
import dns.resolver
from pydantic import BaseModel, Field


class DnsAnalysisResult(BaseModel):
    """Structured DNS reconnaissance output."""

    hostname: str
    is_ip_literal: bool = False
    records: dict[str, list[str]] = Field(default_factory=dict)
    errors: list[str] = Field(default_factory=list)


_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "NS", "TXT")


def analyze_dns(
    hostname: str,
    resolver: dns.resolver.Resolver | None = None,
    timeout: float = 3.0,
) -> DnsAnalysisResult:
    """Query common DNS record types for a hostname, handling IP literals and missing records."""
    try:
        ipaddress.ip_address(hostname)
        return DnsAnalysisResult(hostname=hostname, is_ip_literal=True)
    except ValueError:
        pass

    dns_resolver = resolver or dns.resolver.Resolver()
    dns_resolver.lifetime = timeout

    records: dict[str, list[str]] = {}
    errors: list[str] = []

    for rtype in _RECORD_TYPES:
        try:
            answers = dns_resolver.resolve(hostname, rtype)
            values = [rdata.to_text().strip('"') for rdata in answers]
            if values:
                records[rtype] = values
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            continue
        except dns.exception.DNSException as exc:
            errors.append(f"{rtype}: {exc}")

    return DnsAnalysisResult(hostname=hostname, records=records, errors=errors)
