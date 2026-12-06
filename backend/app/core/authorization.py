from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable
from urllib.parse import urlparse, urlunparse

from pydantic import BaseModel, Field

from backend.app.core.config import ScanMode, Settings

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
ResolverFn = Callable[[str, int], list[str]]

_UNSUPPORTED_SCHEMES = {"file", "ftp", "javascript", "data", "gopher", "ssh", "ldap"}


class TargetAuthorizationError(ValueError):
    """Raised when a target fails syntax, DNS, or authorization policy checks."""


class TargetValidationResult(BaseModel):
    """Structured result of target scope and authorization verification."""

    authorized: bool
    raw_target: str
    normalized_url: str | None = None
    scheme: str | None = None
    hostname: str | None = None
    port: int | None = None
    resolved_ips: list[str] = Field(default_factory=list)
    policy_mode: ScanMode
    reason: str


def default_dns_resolver(hostname: str, port: int) -> list[str]:
    """Resolve a hostname to deduplicated IP strings via the OS resolver."""
    addr_info = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    seen: list[str] = []
    for entry in addr_info:
        ip_str = entry[4][0].split("%")[0]
        if ip_str not in seen:
            seen.append(ip_str)
    return seen


def _parse_ip(value: str) -> IPAddress | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _parse_allowlist_entries(
    entries: list[str],
) -> tuple[set[str], list[IPNetwork]]:
    """Split configured allowlist entries into hostnames and IP networks."""
    allowed_hosts: set[str] = set()
    allowed_networks: list[IPNetwork] = []
    for raw_entry in entries:
        entry = raw_entry.strip().lower().rstrip(".")
        if not entry:
            continue
        try:
            network = ipaddress.ip_network(entry, strict=False)
            allowed_networks.append(network)
        except ValueError:
            allowed_hosts.add(entry)
    return allowed_hosts, allowed_networks


def _ip_in_networks(ip: IPAddress, networks: list[IPNetwork]) -> bool:
    return any(ip in net for net in networks)


class TargetAuthorizer:
    """Enforces strict scope and authorization rules before any scan traffic is sent."""

    def __init__(self, settings: Settings, resolver: ResolverFn | None = None) -> None:
        self._settings = settings
        self._resolver = resolver or default_dns_resolver
        self._allowed_hosts, self._allowed_networks = _parse_allowlist_entries(
            settings.authorized_targets
        )

    def _reject(self, raw_target: str, reason: str, **extra: object) -> TargetValidationResult:
        return TargetValidationResult(
            authorized=False,
            raw_target=raw_target,
            policy_mode=self._settings.scan_mode,
            reason=reason,
            **extra,
        )

    def _parse_target_url(self, raw_target: str) -> tuple[str, str, int, str]:
        cleaned = raw_target.strip()
        if not cleaned:
            raise TargetAuthorizationError("Target URL or hostname must not be empty.")
        if any(ch.isspace() for ch in cleaned):
            raise TargetAuthorizationError("Target URL must not contain whitespace.")
        if cleaned.startswith("//"):
            raise TargetAuthorizationError("Protocol-relative URLs are not permitted.")

        if "://" not in cleaned:
            prefix = (
                cleaned.split(":", 1)[0].lower()
                if ":" in cleaned and not cleaned.startswith("[")
                else ""
            )
            if prefix in _UNSUPPORTED_SCHEMES:
                raise TargetAuthorizationError(
                    f"Unsupported URL scheme '{prefix}'. Only HTTP and HTTPS are allowed."
                )
            candidate = f"http://{cleaned}"
        else:
            candidate = cleaned

        parsed = urlparse(candidate)
        scheme = parsed.scheme.lower()
        if scheme not in {"http", "https"}:
            raise TargetAuthorizationError(
                f"Unsupported URL scheme '{scheme}'. Only HTTP and HTTPS are allowed."
            )
        if parsed.username is not None or parsed.password is not None:
            raise TargetAuthorizationError("Embedded credentials in target URLs are not permitted.")

        try:
            port = parsed.port
        except ValueError as exc:
            raise TargetAuthorizationError("Target URL contains an invalid port number.") from exc

        hostname = (parsed.hostname or "").lower().rstrip(".")
        if not hostname:
            raise TargetAuthorizationError(
                "Target URL must include a valid hostname or IP address."
            )

        resolved_port = port or (443 if scheme == "https" else 80)
        netloc = f"[{hostname}]" if ":" in hostname else hostname
        if port is not None:
            netloc = f"{netloc}:{port}"

        normalized = urlunparse((scheme, netloc, parsed.path or "/", "", parsed.query, ""))
        return scheme, hostname, resolved_port, normalized

    def validate(
        self,
        target: str,
        explicit_authorization: bool = False,
    ) -> TargetValidationResult:
        """Validate URL syntax, resolve DNS, and enforce configured scope policy."""
        try:
            scheme, hostname, port, normalized_url = self._parse_target_url(target)
        except TargetAuthorizationError as exc:
            return self._reject(target, str(exc))

        try:
            resolved_ip_strs = self._resolver(hostname, port)
        except OSError as exc:
            return self._reject(
                target,
                f"DNS resolution failed for '{hostname}': {exc}",
                normalized_url=normalized_url,
                scheme=scheme,
                hostname=hostname,
                port=port,
            )

        if not resolved_ip_strs:
            return self._reject(
                target,
                f"DNS resolution returned no IP addresses for '{hostname}'.",
                normalized_url=normalized_url,
                scheme=scheme,
                hostname=hostname,
                port=port,
            )

        resolved_ips: list[IPAddress] = []
        for ip_str in resolved_ip_strs:
            ip_obj = _parse_ip(ip_str)
            if ip_obj is None:
                return self._reject(
                    target,
                    f"Resolver returned invalid IP address '{ip_str}'.",
                    normalized_url=normalized_url,
                    scheme=scheme,
                    hostname=hostname,
                    port=port,
                )
            resolved_ips.append(ip_obj)

        common_meta = {
            "normalized_url": normalized_url,
            "scheme": scheme,
            "hostname": hostname,
            "port": port,
            "resolved_ips": resolved_ip_strs,
        }

        # Block link-local (e.g., cloud metadata 169.254.169.254), multicast, and unspecified IPs.
        for ip_obj in resolved_ips:
            if ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
                return self._reject(
                    target,
                    f"Target resolved to restricted address '{ip_obj}'.",
                    **common_meta,
                )

        host_ip = _parse_ip(hostname)
        is_strict_loopback = (
            (hostname == "localhost" or (host_ip is not None and host_ip.is_loopback))
            and all(ip_obj.is_loopback for ip_obj in resolved_ips)
        )

        if self._settings.scan_mode == ScanMode.LOCAL_ONLY:
            if is_strict_loopback:
                return TargetValidationResult(
                    authorized=True,
                    raw_target=target,
                    policy_mode=self._settings.scan_mode,
                    reason="Target is an authorized local loopback environment.",
                    **common_meta,
                )
            return self._reject(
                target,
                (
                    "Policy is 'local_only'; only localhost and loopback targets "
                    "(127.0.0.0/8, ::1) are permitted."
                ),
                **common_meta,
            )

        # ALLOWLIST mode
        if is_strict_loopback:
            return TargetValidationResult(
                authorized=True,
                raw_target=target,
                policy_mode=self._settings.scan_mode,
                reason="Target is an authorized local loopback environment.",
                **common_meta,
            )

        if not explicit_authorization:
            return self._reject(
                target,
                "Non-loopback targets require explicit authorization confirmation.",
                **common_meta,
            )

        host_in_allowlist = hostname in self._allowed_hosts or (
            host_ip is not None and _ip_in_networks(host_ip, self._allowed_networks)
        )
        if not host_in_allowlist:
            return self._reject(
                target,
                f"Target '{hostname}' is not listed in AUTHORIZED_TARGETS.",
                **common_meta,
            )

        return TargetValidationResult(
            authorized=True,
            raw_target=target,
            policy_mode=self._settings.scan_mode,
            reason="Target matches AUTHORIZED_TARGETS and explicit authorization was confirmed.",
            **common_meta,
        )

    def assert_authorized(
        self,
        target: str,
        explicit_authorization: bool = False,
    ) -> TargetValidationResult:
        """Validate target and raise TargetAuthorizationError if unauthorized."""
        result = self.validate(target, explicit_authorization=explicit_authorization)
        if not result.authorized:
            raise TargetAuthorizationError(result.reason)
        return result
