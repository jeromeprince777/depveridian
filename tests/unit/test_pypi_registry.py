"""Unit tests for bounded HTTP client and PyPI registry adapter."""

from __future__ import annotations

import os

import httpx
import pytest

from depveridian.config import DepveridianSettings
from depveridian.registries import (
    BoundedRegistryHTTPClient,
    PyPIRegistryAdapter,
    validate_outbound_url,
)
from depveridian.schemas import Ecosystem, VerificationStatus


def _pypi_sample_payload(
    *,
    name: str = "requests",
    latest: str = "2.32.3",
    yanked: bool = False,
    inactive: bool = False,
) -> dict:
    classifiers = ["License :: OSI Approved :: Apache Software License"]
    if inactive:
        classifiers.append("Development Status :: 7 - Inactive")
    return {
        "info": {
            "name": name,
            "version": latest,
            "summary": "Python HTTP for Humans.",
            "license_expression": "Apache-2.0",
            "author": "Kenneth Reitz",
            "project_urls": {
                "Source": "https://github.com/psf/requests",
                "Homepage": "https://requests.readthedocs.io",
            },
            "classifiers": classifiers,
            "requires_python": ">=3.8",
        },
        "releases": {
            "2.32.2": [
                {
                    "upload_time_iso_8601": "2024-05-21T12:00:00Z",
                    "yanked": False,
                }
            ],
            latest: [
                {
                    "upload_time_iso_8601": "2024-05-29T15:30:00Z",
                    "yanked": yanked,
                    "yanked_reason": "Broken release" if yanked else None,
                }
            ],
        },
    }


async def test_pypi_adapter_verifies_existing_and_normalized_package() -> None:
    requested_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested_urls.append(str(request.url))
        return httpx.Response(200, json=_pypi_sample_payload(name="PyYAML", latest="6.0.2"))

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        adapter = PyPIRegistryAdapter(client, settings)
        meta = await adapter.verify_package("py_yaml", version="6.0.2")

    assert requested_urls == ["https://pypi.org/pypi/py-yaml/json"]
    assert meta.status is VerificationStatus.EXISTS
    assert meta.normalized_name == "py-yaml"
    assert meta.latest_version == "6.0.2"
    assert meta.license_expression == "Apache-2.0"
    assert meta.repository_url == "https://github.com/psf/requests"
    assert "Kenneth Reitz" in meta.maintainers
    assert "6.0.2" in meta.release_timestamps


async def test_pypi_adapter_detects_missing_package_and_missing_version() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if "nonexistent" in str(request.url):
            return httpx.Response(404, json={"message": "Not Found"})
        return httpx.Response(200, json=_pypi_sample_payload())

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        adapter = PyPIRegistryAdapter(client, settings)
        missing = await adapter.verify_package("nonexistent-hallucinated-pkg")
        missing_ver = await adapter.verify_package("requests", version="99.99.99")

    assert missing.status is VerificationStatus.NOT_FOUND
    assert missing_ver.status is VerificationStatus.VERSION_NOT_FOUND
    assert missing_ver.latest_version == "2.32.3"


async def test_pypi_adapter_detects_yanked_and_deprecated_releases() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=_pypi_sample_payload(yanked=True, inactive=True))

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        adapter = PyPIRegistryAdapter(client, settings)
        meta = await adapter.verify_package("requests", version="2.32.3")

    assert meta.status is VerificationStatus.EXISTS
    assert meta.is_yanked is True
    assert meta.yank_reason == "Broken release"
    assert meta.is_deprecated is True


async def test_pypi_adapter_distinguishes_timeout_5xx_and_rate_limit() -> None:
    def timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    def rate_limit_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(429, headers={"Retry-After": "10"})

    def server_error_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(timeout_handler)
    ) as c1:
        res_timeout = await PyPIRegistryAdapter(c1, settings).verify_package("requests")
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(rate_limit_handler)
    ) as c2:
        res_429 = await PyPIRegistryAdapter(c2, settings).verify_package("requests")
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(server_error_handler)
    ) as c3:
        res_503 = await PyPIRegistryAdapter(c3, settings).verify_package("requests")

    assert res_timeout.status is VerificationStatus.REGISTRY_UNAVAILABLE
    assert res_429.status is VerificationStatus.RATE_LIMITED
    assert res_503.status is VerificationStatus.REGISTRY_UNAVAILABLE


async def test_pypi_adapter_rejects_invalid_names_without_network() -> None:
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={})

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        meta = await PyPIRegistryAdapter(client, settings).verify_package("../bad/name")

    assert called is False
    assert meta.status is VerificationStatus.INVALID_PACKAGE_NAME


async def test_pypi_adapter_handles_malformed_json() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"{not-json")

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        meta = await PyPIRegistryAdapter(client, settings).verify_package("requests")

    assert meta.status is VerificationStatus.REGISTRY_UNAVAILABLE
    assert meta.error_detail is not None


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://pypi.org/pypi/requests/json",
        "https://127.0.0.1/pypi/requests/json",
        "https://169.254.169.254/latest/meta-data",
        "https://localhost/pypi/requests/json",
        "https://user:secret@pypi.org/pypi/requests/json",
        "https://attacker.example/pypi/requests/json",
    ],
)
def test_validate_outbound_url_blocks_ssrf(bad_url: str) -> None:
    with pytest.raises(ValueError):
        validate_outbound_url(bad_url)


async def test_pypi_adapter_classifier_license_homepage_and_pep440_match() -> None:
    payload = {
        "info": {
            "name": "sample-pkg",
            "version": "2024.5.29",
            "summary": "",
            "home_page": "https://example.org/sample",
            "maintainer": "Alice",
            "classifiers": ["License :: OSI Approved :: MIT License"],
        },
        "releases": {
            "2024.5.29": [{"upload_time_iso_8601": "2024-05-29T00:00:00+00:00", "yanked": False}],
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=payload)

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        meta = await PyPIRegistryAdapter(client, settings).verify_package(
            "sample-pkg", version="2024.05.29"
        )

    assert meta.status is VerificationStatus.EXISTS
    assert meta.license_raw == "License :: OSI Approved :: MIT License"
    assert meta.repository_url == "https://example.org/sample"
    assert meta.maintainers == ["Alice"]


async def test_http_client_retries_transient_503_and_supports_post_json() -> None:
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        if request.method == "GET" and calls == 1:
            return httpx.Response(503)
        return httpx.Response(200, json={"ok": True})

    settings = DepveridianSettings(max_retries=1)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        res_get = await client.get_json("https://pypi.org/pypi/requests/json")
        res_post = await client.post_json("https://api.osv.dev/v1/querybatch", {"queries": []})

    assert res_get.status_code == 200
    assert res_get.data == {"ok": True}
    assert res_post.status_code == 200
    assert calls == 3


@pytest.mark.live
async def test_live_pypi_requests_lookup() -> None:
    if os.environ.get("DEPVERIDIAN_RUN_LIVE_TESTS") != "1":
        pytest.skip("Set DEPVERIDIAN_RUN_LIVE_TESTS=1 to run live registry tests")
    settings = DepveridianSettings()
    async with BoundedRegistryHTTPClient(settings) as client:
        meta = await PyPIRegistryAdapter(client, settings).verify_package("requests")
    assert meta.ecosystem is Ecosystem.PYPI
    assert meta.status in {VerificationStatus.EXISTS, VerificationStatus.REGISTRY_UNAVAILABLE}
