"""Unit tests for npm registry adapter with scoped package support."""

from __future__ import annotations

import os

import httpx
import pytest

from depveridian.config import DepveridianSettings
from depveridian.registries import BoundedRegistryHTTPClient, NpmRegistryAdapter
from depveridian.schemas import Ecosystem, VerificationStatus


def _npm_sample_payload(
    *,
    name: str = "express",
    latest: str = "4.21.2",
    deprecated: str | None = None,
) -> dict:
    return {
        "name": name,
        "description": "Fast, unopinionated, minimalist web framework",
        "dist-tags": {"latest": latest},
        "time": {
            "created": "2010-12-29T19:38:25.450Z",
            "modified": "2025-01-10T10:00:00.000Z",
            "4.21.1": "2024-10-01T12:00:00.000Z",
            latest: "2024-12-10T12:00:00.000Z",
        },
        "versions": {
            "4.21.1": {
                "name": name,
                "version": "4.21.1",
                "license": "MIT",
                "repository": {
                    "type": "git",
                    "url": "git+https://github.com/expressjs/express.git",
                },
                "maintainers": [{"name": "dougwilson", "email": "doug@example.com"}],
                "dist": {"shasum": "abc123", "integrity": "sha512-xyz"},
            },
            latest: {
                "name": name,
                "version": latest,
                "license": "MIT",
                "deprecated": deprecated,
                "repository": {
                    "type": "git",
                    "url": "git+https://github.com/expressjs/express.git",
                },
                "maintainers": [{"name": "dougwilson", "email": "doug@example.com"}],
                "dist": {"shasum": "def456", "integrity": "sha512-uvw"},
            },
        },
    }


async def test_npm_adapter_verifies_unscoped_and_scoped_packages() -> None:
    requested_paths: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_paths.append(request.url.raw_path.decode("ascii"))
        if "%2F" in request.url.raw_path.decode("ascii").upper():
            return httpx.Response(
                200, json=_npm_sample_payload(name="@types/node", latest="22.10.1")
            )
        return httpx.Response(200, json=_npm_sample_payload())

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        adapter = NpmRegistryAdapter(client, settings)
        unscoped = await adapter.verify_package("express", version="4.21.2")
        scoped = await adapter.verify_package("@types/node", version="22.10.1")

    assert requested_paths[0] == "/express"
    assert requested_paths[1].lower() == "/@types%2fnode"
    assert unscoped.status is VerificationStatus.EXISTS
    assert unscoped.repository_url == "https://github.com/expressjs/express"
    assert unscoped.maintainers == ["dougwilson"]
    assert unscoped.license_expression == "MIT"
    assert scoped.status is VerificationStatus.EXISTS
    assert scoped.normalized_name == "@types/node"


async def test_npm_adapter_detects_missing_version_deprecated_and_unpublished() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path.endswith("missing-pkg"):
            return httpx.Response(404, json={"error": "Not found"})
        if path.endswith("unpublished-pkg"):
            return httpx.Response(
                200, json={"name": "unpublished-pkg", "time": {"unpublished": {}}}
            )
        return httpx.Response(
            200,
            json=_npm_sample_payload(deprecated="Use @org/replacement instead"),
        )

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        adapter = NpmRegistryAdapter(client, settings)
        not_found = await adapter.verify_package("missing-pkg")
        unpublished = await adapter.verify_package("unpublished-pkg")
        missing_ver = await adapter.verify_package("express", version="99.0.0")
        deprecated = await adapter.verify_package("express", version="4.21.2")

    assert not_found.status is VerificationStatus.NOT_FOUND
    assert unpublished.status is VerificationStatus.NOT_FOUND
    assert missing_ver.status is VerificationStatus.VERSION_NOT_FOUND
    assert deprecated.is_deprecated is True
    assert deprecated.deprecation_message == "Use @org/replacement instead"


async def test_npm_adapter_rejects_invalid_names_and_handles_network_errors() -> None:
    called = False

    def rate_limit_handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(429, headers={"Retry-After": "10"})

    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timeout", request=request)

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(rate_limit_handler)
    ) as c1:
        adapter1 = NpmRegistryAdapter(c1, settings)
        invalid = await adapter1.verify_package("InvalidUpperCase")
        assert called is False
        assert invalid.status is VerificationStatus.INVALID_PACKAGE_NAME

        limited = await adapter1.verify_package("express")
        assert limited.status is VerificationStatus.RATE_LIMITED

    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(timeout_handler)
    ) as c2:
        unavailable = await NpmRegistryAdapter(c2, settings).verify_package("express")
        assert unavailable.status is VerificationStatus.REGISTRY_UNAVAILABLE


@pytest.mark.live
async def test_live_npm_scoped_lookup() -> None:
    if os.environ.get("DEPVERIDIAN_RUN_LIVE_TESTS") != "1":
        pytest.skip("Set DEPVERIDIAN_RUN_LIVE_TESTS=1 to run live registry tests")
    settings = DepveridianSettings()
    async with BoundedRegistryHTTPClient(settings) as client:
        meta = await NpmRegistryAdapter(client, settings).verify_package("@types/node")
    assert meta.ecosystem is Ecosystem.NPM
    assert meta.status in {VerificationStatus.EXISTS, VerificationStatus.REGISTRY_UNAVAILABLE}
