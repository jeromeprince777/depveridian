"""Deterministic offline demonstration showcasing Depveridian end-to-end."""

from __future__ import annotations

import tempfile
from pathlib import Path

import httpx

from depveridian.analysis import (
    DependencyDiffReport,
    VerificationEngine,
    diff_inventories,
)
from depveridian.cache import SQLiteCache
from depveridian.config import DepveridianSettings
from depveridian.policies import PolicyEvaluator, load_default_policy
from depveridian.registries import BoundedRegistryHTTPClient
from depveridian.reporters import build_scan_report
from depveridian.schemas import (
    DependencyInventory,
    DependencyRecord,
    Ecosystem,
    ScanReport,
    SourceLocation,
)


def _demo_mock_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://pypi.org/pypi/requests/json":
            return httpx.Response(
                200,
                json={
                    "info": {
                        "name": "requests",
                        "version": "2.32.3",
                        "license_expression": "Apache-2.0",
                        "project_urls": {"Source": "https://github.com/psf/requests"},
                    },
                    "releases": {
                        "2.32.3": [
                            {"upload_time_iso_8601": "2024-05-29T00:00:00Z", "yanked": False}
                        ]
                    },
                },
            )
        if url == "https://pypi.org/pypi/demo-insecure-lib/json":
            return httpx.Response(
                200,
                json={
                    "info": {
                        "name": "demo-insecure-lib",
                        "version": "1.2.4",
                        "license_expression": "MIT",
                        "project_urls": {"Source": "https://example.org/demo-insecure-lib"},
                    },
                    "releases": {
                        "1.2.0": [
                            {"upload_time_iso_8601": "2024-01-10T00:00:00Z", "yanked": False}
                        ],
                        "1.2.4": [
                            {"upload_time_iso_8601": "2024-06-10T00:00:00Z", "yanked": False}
                        ],
                    },
                },
            )
        if url == "https://registry.npmjs.org/express":
            return httpx.Response(
                200,
                json={
                    "name": "express",
                    "dist-tags": {"latest": "4.21.2"},
                    "time": {"4.21.2": "2024-12-10T00:00:00Z"},
                    "versions": {
                        "4.21.2": {
                            "name": "express",
                            "version": "4.21.2",
                            "license": "MIT",
                            "repository": {"url": "https://github.com/expressjs/express"},
                        }
                    },
                },
            )
        if url == "https://api.osv.dev/v1/querybatch":
            return httpx.Response(
                200,
                json={
                    "results": [
                        {"vulns": []},
                        {"vulns": [{"id": "GHSA-demo-0001-vuln"}]},
                        {"vulns": []},
                    ]
                },
            )
        if url == "https://api.osv.dev/v1/vulns/GHSA-demo-0001-vuln":
            return httpx.Response(
                200,
                json={
                    "id": "GHSA-demo-0001-vuln",
                    "aliases": ["CVE-2025-00001"],
                    "summary": "Synthetic demo vulnerability in demo-insecure-lib",
                    "database_specific": {"severity": "HIGH"},
                    "affected": [
                        {"ranges": [{"type": "ECOSYSTEM", "events": [{"fixed": "1.2.4"}]}]}
                    ],
                    "references": [{"url": "https://osv.dev/vulnerability/GHSA-demo-0001-vuln"}],
                },
            )
        return httpx.Response(404, json={"message": "Not Found"})

    return httpx.MockTransport(handler)


async def run_offline_demo() -> tuple[ScanReport, DependencyDiffReport]:
    """Execute a deterministic offline demonstration across verification, OSV, diff, and policy."""
    base_inventory = DependencyInventory(
        manifest_files=["requirements.txt", "package-lock.json"],
        records=[
            DependencyRecord(
                raw_declaration="requests==2.31.0",
                raw_name="requests",
                normalized_name="requests",
                ecosystem=Ecosystem.PYPI,
                resolved_version="2.31.0",
                location=SourceLocation(file_path="requirements.txt", line=1),
            ),
            DependencyRecord(
                raw_declaration="express@4.21.2",
                raw_name="express",
                normalized_name="express",
                ecosystem=Ecosystem.NPM,
                resolved_version="4.21.2",
                location=SourceLocation(file_path="package-lock.json"),
            ),
        ],
    )

    candidate_inventory = DependencyInventory(
        manifest_files=["requirements.txt", "package-lock.json"],
        records=[
            DependencyRecord(
                raw_declaration="requests==2.32.3",
                raw_name="requests",
                normalized_name="requests",
                ecosystem=Ecosystem.PYPI,
                resolved_version="2.32.3",
                location=SourceLocation(file_path="requirements.txt", line=1),
            ),
            DependencyRecord(
                raw_declaration="demo-insecure-lib==1.2.0",
                raw_name="demo-insecure-lib",
                normalized_name="demo-insecure-lib",
                ecosystem=Ecosystem.PYPI,
                resolved_version="1.2.0",
                location=SourceLocation(file_path="requirements.txt", line=2),
            ),
            DependencyRecord(
                raw_declaration="fastapi-middleware-utils==0.1.0",
                raw_name="fastapi-middleware-utils",
                normalized_name="fastapi-middleware-utils",
                ecosystem=Ecosystem.PYPI,
                resolved_version="0.1.0",
                location=SourceLocation(file_path="requirements.txt", line=3),
            ),
            DependencyRecord(
                raw_declaration="reqeusts==1.0.0",
                raw_name="reqeusts",
                normalized_name="reqeusts",
                ecosystem=Ecosystem.PYPI,
                resolved_version="1.0.0",
                location=SourceLocation(file_path="requirements.txt", line=4),
            ),
            DependencyRecord(
                raw_declaration="express@4.21.2",
                raw_name="express",
                normalized_name="express",
                ecosystem=Ecosystem.NPM,
                resolved_version="4.21.2",
                location=SourceLocation(file_path="package-lock.json"),
            ),
        ],
    )

    with tempfile.TemporaryDirectory(prefix="depveridian-demo-") as tmp:
        cache_dir = Path(tmp) / "cache"
        settings = DepveridianSettings(cache_dir=cache_dir, max_retries=0)
        async with BoundedRegistryHTTPClient(settings, transport=_demo_mock_transport()) as client:
            engine = VerificationEngine(
                settings=settings,
                http_client=client,
                cache=SQLiteCache(cache_dir),
            )
            bundle = await engine.verify_inventory(candidate_inventory)

    diff_report = diff_inventories(
        base_ref="demo-base",
        head_ref="demo-candidate",
        base_inventory=base_inventory,
        head_inventory=candidate_inventory,
        base_findings=[],
        head_findings=bundle.findings,
    )

    evaluator = PolicyEvaluator(load_default_policy())
    evaluation = evaluator.evaluate_bundle(bundle)
    report = build_scan_report(
        target="offline-demo (synthetic fixtures)",
        bundle=bundle,
        diff_report=diff_report,
        evaluation=evaluation,
    )
    return report, diff_report
