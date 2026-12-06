from __future__ import annotations

import threading
import time
from urllib.parse import urljoin

import requests

from backend.app.core.authorization import TargetAuthorizationError, TargetAuthorizer
from backend.app.core.config import Settings


class RateLimiter:
    """Thread-safe token-interval rate limiter for outbound scanner requests."""

    def __init__(self, requests_per_second: float) -> None:
        self._min_interval = 1.0 / max(requests_per_second, 0.1)
        self._lock = threading.Lock()
        self._last_request_at = 0.0

    def wait(self) -> None:
        """Sleep if needed to respect the configured request rate."""
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_request_at
            if elapsed < self._min_interval:
                time.sleep(self._min_interval - elapsed)
            self._last_request_at = time.monotonic()


class SafeHttpClient:
    """HTTP client enforcing target authorization, rate limits, timeouts, and safe redirects."""

    def __init__(
        self,
        settings: Settings,
        authorizer: TargetAuthorizer,
        session: requests.Session | None = None,
    ) -> None:
        self._settings = settings
        self._authorizer = authorizer
        self._rate_limiter = RateLimiter(settings.rate_limit_requests_per_second)
        self._session = session or requests.Session()
        self._session.headers.update({"User-Agent": settings.user_agent})

    def get(
        self,
        url: str,
        explicit_authorization: bool = False,
    ) -> tuple[requests.Response, list[str]]:
        """Perform an authorized GET request, validating every redirect hop."""
        redirect_chain: list[str] = []
        current_url = self._authorizer.assert_authorized(
            url, explicit_authorization=explicit_authorization
        ).normalized_url
        assert current_url is not None

        for _ in range(self._settings.max_redirects + 1):
            self._rate_limiter.wait()
            response = self._session.get(
                current_url,
                timeout=self._settings.request_timeout_seconds,
                allow_redirects=False,
            )

            if response.is_redirect or response.is_permanent_redirect:
                location = response.headers.get("Location")
                if not location:
                    return response, redirect_chain
                next_url = urljoin(current_url, location)
                redirect_chain.append(next_url)
                validated = self._authorizer.assert_authorized(
                    next_url, explicit_authorization=explicit_authorization
                )
                assert validated.normalized_url is not None
                current_url = validated.normalized_url
                continue

            return response, redirect_chain

        raise TargetAuthorizationError(
            f"Exceeded maximum redirect limit ({self._settings.max_redirects})."
        )
