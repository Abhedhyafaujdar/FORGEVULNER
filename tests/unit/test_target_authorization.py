import pytest

from backend.app.core.authorization import TargetAuthorizationError, TargetAuthorizer
from backend.app.core.config import ScanMode, Settings


def _fake_resolver(mapping: dict[str, list[str]]):
    def _resolve(hostname: str, _port: int) -> list[str]:
        if hostname not in mapping:
            raise OSError(f"Name or service not known: {hostname}")
        return mapping[hostname]

    return _resolve


def test_local_only_allows_loopback_targets() -> None:
    settings = Settings(scan_mode=ScanMode.LOCAL_ONLY)
    authorizer = TargetAuthorizer(
        settings,
        resolver=_fake_resolver(
            {"localhost": ["127.0.0.1"], "127.0.0.1": ["127.0.0.1"], "::1": ["::1"]}
        ),
    )

    res_localhost = authorizer.validate("http://localhost:3000")
    assert res_localhost.authorized is True
    assert res_localhost.normalized_url == "http://localhost:3000/"
    assert res_localhost.port == 3000

    res_ipv4 = authorizer.validate("127.0.0.1:8000")
    assert res_ipv4.authorized is True
    assert res_ipv4.normalized_url == "http://127.0.0.1:8000/"

    res_ipv6 = authorizer.validate("http://[::1]:8443")
    assert res_ipv6.authorized is True
    assert res_ipv6.hostname == "::1"
    assert res_ipv6.port == 8443


def test_local_only_rejects_external_and_dns_spoofed_targets() -> None:
    settings = Settings(scan_mode=ScanMode.LOCAL_ONLY)
    authorizer = TargetAuthorizer(
        settings,
        resolver=_fake_resolver(
            {
                "example.com": ["93.184.216.34"],
                "rebind.example": ["127.0.0.1"],
                "localhost": ["93.184.216.34"],
            }
        ),
    )

    assert authorizer.validate("https://example.com").authorized is False
    assert authorizer.validate("http://rebind.example").authorized is False
    assert authorizer.validate("http://localhost").authorized is False


def test_rejects_dangerous_url_constructs() -> None:
    settings = Settings(scan_mode=ScanMode.LOCAL_ONLY)
    authorizer = TargetAuthorizer(settings, resolver=_fake_resolver({"localhost": ["127.0.0.1"]}))

    for bad_target in [
        "",
        "   ",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://localhost",
        "http://admin:secret@localhost:8000",
        "//localhost/test",
        "http://localhost:99999",
        "http://localhost/path with spaces",
    ]:
        result = authorizer.validate(bad_target)
        assert result.authorized is False, f"Expected rejection for {bad_target!r}"


def test_allowlist_requires_explicit_authorization_and_blocks_metadata_ip() -> None:
    settings = Settings(
        scan_mode=ScanMode.ALLOWLIST,
        authorized_targets=["juice-shop.lab", "192.168.56.0/24"],
    )
    authorizer = TargetAuthorizer(
        settings,
        resolver=_fake_resolver(
            {
                "juice-shop.lab": ["192.168.56.101"],
                "192.168.56.20": ["192.168.56.20"],
                "unlisted.lab": ["192.168.56.50"],
                "metadata.lab": ["169.254.169.254"],
            }
        ),
    )

    # Non-loopback without explicit_authorization must fail
    no_confirm = authorizer.validate("http://juice-shop.lab:3000", explicit_authorization=False)
    assert no_confirm.authorized is False

    # Allowlisted host with explicit_authorization succeeds
    confirmed = authorizer.validate("http://juice-shop.lab:3000", explicit_authorization=True)
    assert confirmed.authorized is True

    # Allowlisted CIDR IP with explicit_authorization succeeds
    cidr_ip = authorizer.validate("http://192.168.56.20:8080", explicit_authorization=True)
    assert cidr_ip.authorized is True

    # Unlisted host fails even with explicit_authorization=True
    unlisted = authorizer.validate("http://unlisted.lab", explicit_authorization=True)
    assert unlisted.authorized is False

    # Link-local metadata IP is always blocked even if allowlist mode is enabled
    metadata_settings = Settings(
        scan_mode=ScanMode.ALLOWLIST,
        authorized_targets=["metadata.lab", "169.254.169.254"],
    )
    meta_authorizer = TargetAuthorizer(
        metadata_settings,
        resolver=_fake_resolver({"metadata.lab": ["169.254.169.254"]}),
    )
    res = meta_authorizer.validate("http://metadata.lab", explicit_authorization=True)
    assert res.authorized is False


def test_assert_authorized_raises_on_rejection() -> None:
    settings = Settings(scan_mode=ScanMode.LOCAL_ONLY)
    authorizer = TargetAuthorizer(
        settings,
        resolver=_fake_resolver({"example.com": ["93.184.216.34"]}),
    )

    with pytest.raises(TargetAuthorizationError):
        authorizer.assert_authorized("https://example.com")
