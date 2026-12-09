"""Bounded, SSRF-protected async HTTP client for trusted registry and advisory APIs."""

from __future__ import annotations

import asyncio
import ipaddress
import random
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

import httpx

from depveridian import __version__
from depveridian.config import TRUSTED_PUBLIC_HOSTS, DepveridianSettings

USER_AGENT = f"Depveridian/{__version__} (+https://github.com/jeromeprince777/depveridian)"
_MAX_RESPONSE_BYTES = 50 * 1024 * 1024  # 50 MiB ceiling for large multi-wheel registry JSONs


def validate_outbound_url(url: str, *, allow_custom_registries: bool = False) -> str:
    """Ensure an outbound request URL targets an approved HTTPS host and never local/private IPs."""
    parsed = urlparse(url.strip())
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Outbound URL must be a valid HTTPS URL: {url!r}")
    if parsed.username or parsed.password:
        raise ValueError("Outbound URL must not include embedded credentials")

    host = parsed.hostname.lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise ValueError(f"Loopback/local host disallowed: {host!r}")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None and (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
    ):
        raise ValueError(f"Non-public IP target disallowed: {host!r}")

    if not allow_custom_registries and host not in TRUSTED_PUBLIC_HOSTS:
        raise ValueError(f"Untrusted outbound host disallowed: {host!r}")

    return url


@dataclass(frozen=True, slots=True)
class HTTPJsonResult:
    """Outcome of a JSON HTTP request without conflating errors with missing resources."""

    status_code: int | None
    data: dict[str, Any] | list[Any] | None = None
    rate_limited: bool = False
    unavailable: bool = False
    error_detail: str | None = None


class BoundedRegistryHTTPClient:
    """Async HTTPX wrapper with concurrency bounds, timeouts, retries, and SSRF protection."""

    def __init__(
        self,
        settings: DepveridianSettings | None = None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings or DepveridianSettings()
        self._semaphore = asyncio.Semaphore(self._settings.max_concurrency)
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(self._settings.request_timeout_seconds),
            limits=httpx.Limits(
                max_connections=self._settings.max_concurrency * 2,
                max_keepalive_connections=self._settings.max_concurrency,
            ),
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
            follow_redirects=False,
            transport=transport,
        )

    async def __aenter__(self) -> BoundedRegistryHTTPClient:
        return self

    async def __aexit__(self, *args: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        """Close underlying HTTPX connection pool."""
        await self._client.aclose()

    async def get_json(self, url: str) -> HTTPJsonResult:
        """Fetch JSON over GET with SSRF guard, bounded concurrency, and retry backoff."""
        return await self._request_json("GET", url)

    async def post_json(self, url: str, payload: dict[str, Any]) -> HTTPJsonResult:
        """Send JSON over POST with SSRF guard, bounded concurrency, and retry backoff."""
        return await self._request_json("POST", url, json_payload=payload)

    async def _request_json(
        self,
        method: str,
        url: str,
        *,
        json_payload: dict[str, Any] | None = None,
    ) -> HTTPJsonResult:
        validated_url = validate_outbound_url(
            url, allow_custom_registries=self._settings.allow_custom_registries
        )

        last_error: str | None = None
        attempts = self._settings.max_retries + 1

        async with self._semaphore:
            for attempt in range(attempts):
                try:
                    response = await self._client.request(
                        method,
                        validated_url,
                        json=json_payload,
                    )
                except (httpx.TimeoutException, httpx.RequestError) as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    if attempt < attempts - 1:
                        await asyncio.sleep(_backoff_seconds(attempt))
                        continue
                    return HTTPJsonResult(
                        status_code=None,
                        unavailable=True,
                        error_detail=last_error,
                    )

                if response.status_code == 200:
                    if len(response.content) > _MAX_RESPONSE_BYTES:
                        return HTTPJsonResult(
                            status_code=200,
                            unavailable=True,
                            error_detail="Response exceeded maximum permitted metadata size",
                        )
                    try:
                        parsed = response.json()
                    except ValueError as exc:
                        return HTTPJsonResult(
                            status_code=200,
                            unavailable=True,
                            error_detail=f"Invalid JSON payload from registry: {exc}",
                        )
                    if not isinstance(parsed, (dict, list)):
                        return HTTPJsonResult(
                            status_code=200,
                            unavailable=True,
                            error_detail="Unexpected non-object JSON response",
                        )
                    return HTTPJsonResult(status_code=200, data=parsed)

                if response.status_code == 404:
                    return HTTPJsonResult(status_code=404)

                if response.status_code == 429:
                    retry_after = _parse_retry_after(response.headers.get("Retry-After"))
                    if attempt < attempts - 1 and retry_after <= 2.0:
                        await asyncio.sleep(retry_after)
                        continue
                    return HTTPJsonResult(
                        status_code=429,
                        rate_limited=True,
                        error_detail="Registry rate limit exceeded (HTTP 429)",
                    )

                if 500 <= response.status_code < 600:
                    last_error = f"HTTP {response.status_code} from registry"
                    if attempt < attempts - 1:
                        await asyncio.sleep(_backoff_seconds(attempt))
                        continue
                    return HTTPJsonResult(
                        status_code=response.status_code,
                        unavailable=True,
                        error_detail=last_error,
                    )

                return HTTPJsonResult(
                    status_code=response.status_code,
                    unavailable=True,
                    error_detail=f"Unexpected HTTP {response.status_code} from registry",
                )

        return HTTPJsonResult(
            status_code=None,
            unavailable=True,
            error_detail=last_error or "Registry request failed",
        )


def _backoff_seconds(attempt: int) -> float:
    base = 0.15 * (2**attempt)
    jitter = random.uniform(0.0, 0.05)  # noqa: S311
    return min(base + jitter, 2.0)


def _parse_retry_after(header_value: str | None) -> float:
    if not header_value:
        return 0.5
    try:
        seconds = float(header_value.strip())
        return max(0.0, min(seconds, 5.0))
    except ValueError:
        return 0.5
