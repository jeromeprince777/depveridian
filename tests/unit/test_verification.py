"""Unit and integration tests for verification, AST import analysis, and risk assessment."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

from depveridian.analysis import (
    RiskAssessor,
    VerificationEngine,
    analyze_python_imports,
    extract_install_commands,
)
from depveridian.cache import SQLiteCache
from depveridian.config import DepveridianSettings
from depveridian.registries import BoundedRegistryHTTPClient
from depveridian.schemas import (
    DependencyRecord,
    DependencySourceKind,
    Ecosystem,
    FindingCategory,
    PolicyOutcome,
    RegistryMetadata,
    SeverityLevel,
    SignalClassification,
    VerificationStatus,
)


def test_extract_install_commands_python_and_npm() -> None:
    text = """
    # AI agent proposed steps:
    $ pip install requests==2.32.3 fastapi-hallucinated-utils
    uv add "pydantic>=2.8.0" -e ./local-pkg
    npm install express@4.21.2 @types/node@22.10.1 --save-dev
    """
    records = extract_install_commands(text)
    names = [(r.ecosystem, r.normalized_name, r.resolved_version, r.source_kind) for r in records]
    assert (Ecosystem.PYPI, "requests", "2.32.3", DependencySourceKind.REGISTRY) in names
    assert (
        Ecosystem.PYPI,
        "fastapi-hallucinated-utils",
        None,
        DependencySourceKind.REGISTRY,
    ) in names
    assert (Ecosystem.PYPI, "local-pkg", None, DependencySourceKind.EDITABLE) in names
    assert (Ecosystem.NPM, "express", "4.21.2", DependencySourceKind.REGISTRY) in names
    assert (Ecosystem.NPM, "@types/node", "22.10.1", DependencySourceKind.REGISTRY) in names


def test_analyze_python_imports_excludes_stdlib_relative_and_local_modules(tmp_path: Path) -> None:
    pkg_dir = tmp_path / "my_app"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "helpers.py").write_text("import json\n", encoding="utf-8")
    (pkg_dir / "main.py").write_text(
        "\n".join(
            [
                "import os",
                "import sys",
                "from pathlib import Path",
                "from . import helpers",
                "import my_app",
                "import yaml",
                "import mysterious_ai_lib",
            ]
        ),
        encoding="utf-8",
    )

    analysis = analyze_python_imports(tmp_path, known_distributions={"requests"})
    assert "os" in analysis.ignored_stdlib
    assert "my_app" in analysis.ignored_local
    by_import = {c.import_name: c for c in analysis.candidates}
    assert "helpers" not in by_import
    assert by_import["yaml"].distribution_name == "pyyaml"
    assert by_import["yaml"].is_uncertain_mapping is False
    assert by_import["mysterious_ai_lib"].distribution_name == "mysterious-ai-lib"
    assert by_import["mysterious_ai_lib"].is_uncertain_mapping is True


async def test_verification_engine_detects_missing_private_and_network_failures(
    tmp_path: Path,
) -> None:
    seen_urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        seen_urls.append(url)
        if "pypi.org/pypi/reqeusts/json" in url:
            return httpx.Response(404, json={"message": "Not Found"})
        if "pypi.org/pypi/flaky-pkg/json" in url:
            return httpx.Response(503)
        if "pypi.org/pypi/requests/json" in url:
            return httpx.Response(
                200,
                json={
                    "info": {
                        "name": "requests",
                        "version": "2.32.3",
                        "project_urls": {"Source": "https://github.com/psf/requests"},
                    },
                    "releases": {
                        "2.32.3": [
                            {"upload_time_iso_8601": "2024-05-29T00:00:00Z", "yanked": False}
                        ]
                    },
                },
            )
        if "api.osv.dev" in url:
            return httpx.Response(200, json={"results": [{"vulns": []}]})
        return httpx.Response(404)

    req_file = tmp_path / "requirements.txt"
    req_file.write_text(
        "\n".join(
            [
                "requests==2.32.3",
                "reqeusts==1.0.0",
                "acme-internal-sdk==0.1.0",
                "flaky-pkg==1.0.0",
            ]
        ),
        encoding="utf-8",
    )

    settings = DepveridianSettings(cache_dir=tmp_path / "cache", max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        engine = VerificationEngine(
            settings=settings,
            http_client=client,
            cache=SQLiteCache(tmp_path / "cache"),
            private_patterns=["acme-*"],
        )
        bundle = await engine.verify_target(req_file)

    # Private package pattern must never be transmitted to public registries or OSV
    assert not any("acme-internal-sdk" in u for u in seen_urls)

    categories = {(f.normalized_name, f.category) for f in bundle.findings}
    assert ("reqeusts", FindingCategory.MISSING_PACKAGE) in categories
    assert ("reqeusts", FindingCategory.TYPOSQUATTING) in categories
    assert ("acme-internal-sdk", FindingCategory.PRIVATE_OR_UNVERIFIED) in categories
    assert ("flaky-pkg", FindingCategory.OPERATIONAL_FAILURE) in categories

    flaky_finding = next(f for f in bundle.findings if f.normalized_name == "flaky-pkg")
    assert flaky_finding.signal_classification is SignalClassification.OPERATIONAL_FAILURE
    assert flaky_finding.policy_outcome is PolicyOutcome.INCONCLUSIVE
    assert "NOT evidence of hallucination" in flaky_finding.message


def test_risk_assessor_recent_release_and_missing_repo_signals() -> None:
    now = datetime(2026, 12, 9, 12, 0, tzinfo=UTC)
    assessor = RiskAssessor(now=now)
    record = DependencyRecord(
        raw_declaration="brand-new==0.1.0",
        raw_name="brand-new",
        normalized_name="brand-new",
        ecosystem=Ecosystem.PYPI,
        resolved_version="0.1.0",
    )
    meta = RegistryMetadata(
        package_name="brand-new",
        normalized_name="brand-new",
        ecosystem=Ecosystem.PYPI,
        requested_version="0.1.0",
        status=VerificationStatus.EXISTS,
        latest_version="0.1.0",
        release_timestamps={"0.1.0": now - timedelta(days=3)},
        repository_url=None,
        registry_source="https://pypi.org/pypi/brand-new/json",
    )
    findings = assessor.assess_package(record, metadata=meta)
    titles = [f.title for f in findings]
    assert any("Missing source repository" in t for t in titles)
    assert any("Recently published release" in t for t in titles)
    assert all(f.severity is SeverityLevel.LOW for f in findings)
