"""Unit tests for OSV vulnerability intelligence integration."""

from __future__ import annotations

import httpx

from depveridian.config import DepveridianSettings
from depveridian.intelligence import OSVClient
from depveridian.registries import BoundedRegistryHTTPClient
from depveridian.schemas import (
    DependencyRecord,
    DependencySourceKind,
    Ecosystem,
    SeverityLevel,
)


def _record(
    name: str,
    ecosystem: Ecosystem,
    resolved_version: str | None,
    *,
    source_kind: DependencySourceKind = DependencySourceKind.REGISTRY,
) -> DependencyRecord:
    return DependencyRecord(
        raw_declaration=f"{name}=={resolved_version}" if resolved_version else name,
        raw_name=name,
        normalized_name=name.lower(),
        ecosystem=ecosystem,
        resolved_version=resolved_version,
        source_kind=source_kind,
    )


async def test_osv_batch_scan_hydrates_deduplicates_and_excludes_withdrawn() -> None:
    vulns_db = {
        "GHSA-1111-2222-3333": {
            "id": "GHSA-1111-2222-3333",
            "aliases": ["CVE-2025-1000"],
            "summary": "High issue in demo-pkg",
            "database_specific": {"severity": "HIGH"},
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}
            ],
            "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2.0.1"}]}]}],
            "references": [{"type": "ADVISORY", "url": "https://example.org/advisory/1"}],
            "published": "2025-02-01T00:00:00Z",
        },
        "PYSEC-2025-42": {
            "id": "PYSEC-2025-42",
            "aliases": ["CVE-2025-1000", "GHSA-1111-2222-3333"],
            "summary": "Duplicate advisory via PYSEC",
            "affected": [{"ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "2.0.1"}]}]}],
        },
        "GHSA-9999-0000-1111": {
            "id": "GHSA-9999-0000-1111",
            "summary": "Withdrawn false alarm",
            "withdrawn": "2025-03-01T00:00:00Z",
        },
        "GHSA-7777-8888-9999": {
            "id": "GHSA-7777-8888-9999",
            "summary": "Advisory without severity field",
        },
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/querybatch":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {
                            "vulns": [
                                {"id": "GHSA-1111-2222-3333"},
                                {"id": "PYSEC-2025-42"},
                                {"id": "GHSA-9999-0000-1111"},
                            ]
                        },
                        {"vulns": [{"id": "GHSA-7777-8888-9999"}]},
                    ]
                },
            )
        vid = request.url.path.rsplit("/", 1)[-1]
        return httpx.Response(200, json=vulns_db[vid])

    records = [
        _record("demo-pkg", Ecosystem.PYPI, "2.0.0"),
        _record("express", Ecosystem.NPM, "4.17.0"),
        _record("unpinned-pkg", Ecosystem.PYPI, None),
        _record("local-git", Ecosystem.PYPI, None, source_kind=DependencySourceKind.GIT),
    ]

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        scan = await OSVClient(client, settings).scan_dependencies(records)

    assert len(scan.incomplete_packages) == 1
    assert scan.incomplete_packages[0].normalized_name == "unpinned-pkg"
    assert len(scan.withdrawn_advisories) == 1
    assert scan.withdrawn_advisories[0].osv_id == "GHSA-9999-0000-1111"

    demo_advs = scan.advisories_by_package[(Ecosystem.PYPI, "demo-pkg", "2.0.0")]
    assert len(demo_advs) == 1
    assert demo_advs[0].osv_id == "GHSA-1111-2222-3333"
    assert "CVE-2025-1000" in demo_advs[0].aliases
    assert "PYSEC-2025-42" in demo_advs[0].aliases
    assert demo_advs[0].severity_label is SeverityLevel.HIGH
    assert demo_advs[0].cvss_score is None  # Never fabricated
    assert demo_advs[0].fixed_versions == ["2.0.1"]

    npm_advs = scan.advisories_by_package[(Ecosystem.NPM, "express", "4.17.0")]
    assert len(npm_advs) == 1
    assert npm_advs[0].severity_label is SeverityLevel.UNKNOWN
    assert npm_advs[0].cvss_score is None


async def test_osv_handles_network_errors_explicitly() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        osv = OSVClient(client, settings)
        scan = await osv.scan_dependencies([_record("requests", Ecosystem.PYPI, "2.31.0")])
        single, err = await osv.query_package(Ecosystem.PYPI, "requests", "2.31.0")

    assert scan.advisories_by_package == {}
    assert len(scan.operational_errors) == 1
    assert single == []
    assert err is not None


async def test_osv_single_package_query_success() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "vulns": [
                    {
                        "id": "GHSA-aaaa-bbbb-cccc",
                        "summary": "Test advisory",
                        "database_specific": {"severity": "CRITICAL"},
                    }
                ]
            },
        )

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        advisories, err = await OSVClient(client, settings).query_package(
            Ecosystem.PYPI, "requests", "2.31.0"
        )

    assert err is None
    assert len(advisories) == 1
    assert advisories[0].severity_label is SeverityLevel.CRITICAL
