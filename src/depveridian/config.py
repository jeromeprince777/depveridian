"""Runtime configuration and environment settings for Depveridian."""

from __future__ import annotations

import ipaddress
import os
from collections.abc import Mapping
from pathlib import Path
from urllib.parse import urlparse

from pydantic import BaseModel, Field, field_validator

DEFAULT_PYPI_BASE_URL = "https://pypi.org"
DEFAULT_NPM_BASE_URL = "https://registry.npmjs.org"
DEFAULT_OSV_BASE_URL = "https://api.osv.dev"
DEFAULT_CACHE_TTL_SECONDS = 3600
DEFAULT_REQUEST_TIMEOUT_SECONDS = 15.0
DEFAULT_MAX_CONCURRENCY = 8

TRUSTED_PUBLIC_HOSTS = frozenset({"pypi.org", "registry.npmjs.org", "api.osv.dev"})


def _validate_trusted_https_url(url: str, *, allow_custom_https: bool = False) -> str:
    """Validate that a service URL uses HTTPS and avoids loopback/link-local SSRF targets."""
    parsed = urlparse(url.strip())
    if parsed.scheme != "https" or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Service URL must be a valid HTTPS URL: {url!r}")
    if parsed.username or parsed.password:
        raise ValueError("Service URL must not embed credentials")

    host = parsed.hostname.lower()
    if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
        raise ValueError(f"Localhost service URLs are disallowed: {host!r}")

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None

    if ip is not None and (
        ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_reserved
    ):
        raise ValueError(f"Non-public IP address is disallowed in service URL: {host!r}")

    if not allow_custom_https and host not in TRUSTED_PUBLIC_HOSTS:
        raise ValueError(
            f"Untrusted registry/API host {host!r}; set allow_custom_registries=True to permit"
        )

    return url.rstrip("/")


class DepveridianSettings(BaseModel):
    """Typed runtime configuration loaded from defaults or DEPVERIDIAN_* env vars."""

    pypi_base_url: str = Field(default=DEFAULT_PYPI_BASE_URL)
    npm_base_url: str = Field(default=DEFAULT_NPM_BASE_URL)
    osv_base_url: str = Field(default=DEFAULT_OSV_BASE_URL)
    allow_custom_registries: bool = Field(default=False)
    offline: bool = Field(default=False)
    cache_dir: Path = Field(default_factory=lambda: Path.home() / ".cache" / "depveridian")
    cache_ttl_seconds: int = Field(default=DEFAULT_CACHE_TTL_SECONDS, ge=0, le=86400 * 30)
    request_timeout_seconds: float = Field(
        default=DEFAULT_REQUEST_TIMEOUT_SECONDS, gt=0.5, le=120.0
    )
    max_concurrency: int = Field(default=DEFAULT_MAX_CONCURRENCY, ge=1, le=32)
    max_retries: int = Field(default=2, ge=0, le=5)

    @field_validator("pypi_base_url", "npm_base_url", "osv_base_url")
    @classmethod
    def _strip_url(cls, value: str) -> str:
        return value.strip().rstrip("/")

    def model_post_init(self, __context: object) -> None:
        _validate_trusted_https_url(
            self.pypi_base_url, allow_custom_https=self.allow_custom_registries
        )
        _validate_trusted_https_url(
            self.npm_base_url, allow_custom_https=self.allow_custom_registries
        )
        _validate_trusted_https_url(self.osv_base_url, allow_custom_https=False)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] | None = None) -> DepveridianSettings:
        """Build settings from DEPVERIDIAN_* environment variables."""
        env = os.environ if environ is None else environ
        kwargs: dict[str, object] = {}

        if "DEPVERIDIAN_ALLOW_CUSTOM_REGISTRIES" in env:
            kwargs["allow_custom_registries"] = env[
                "DEPVERIDIAN_ALLOW_CUSTOM_REGISTRIES"
            ].strip().lower() in {"1", "true", "yes"}
        if "DEPVERIDIAN_PYPI_BASE_URL" in env:
            kwargs["pypi_base_url"] = env["DEPVERIDIAN_PYPI_BASE_URL"]
        if "DEPVERIDIAN_NPM_BASE_URL" in env:
            kwargs["npm_base_url"] = env["DEPVERIDIAN_NPM_BASE_URL"]
        if "DEPVERIDIAN_OSV_BASE_URL" in env:
            kwargs["osv_base_url"] = env["DEPVERIDIAN_OSV_BASE_URL"]
        if "DEPVERIDIAN_OFFLINE" in env:
            kwargs["offline"] = env["DEPVERIDIAN_OFFLINE"].strip().lower() in {"1", "true", "yes"}
        if "DEPVERIDIAN_CACHE_DIR" in env:
            kwargs["cache_dir"] = Path(env["DEPVERIDIAN_CACHE_DIR"])
        if "DEPVERIDIAN_CACHE_TTL_SECONDS" in env:
            kwargs["cache_ttl_seconds"] = int(env["DEPVERIDIAN_CACHE_TTL_SECONDS"])
        if "DEPVERIDIAN_REQUEST_TIMEOUT_SECONDS" in env:
            kwargs["request_timeout_seconds"] = float(env["DEPVERIDIAN_REQUEST_TIMEOUT_SECONDS"])
        if "DEPVERIDIAN_MAX_CONCURRENCY" in env:
            kwargs["max_concurrency"] = int(env["DEPVERIDIAN_MAX_CONCURRENCY"])
        if "DEPVERIDIAN_MAX_RETRIES" in env:
            kwargs["max_retries"] = int(env["DEPVERIDIAN_MAX_RETRIES"])

        return cls.model_validate(kwargs)
