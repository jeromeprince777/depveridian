"""Targeted unit tests covering parser, license, risk, and policy edge cases."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
from typer.testing import CliRunner

from depveridian.analysis import RiskAssessor, VerificationEngine
from depveridian.cache import SQLiteCache
from depveridian.cli import app
from depveridian.config import DepveridianSettings
from depveridian.intelligence import build_license_finding, normalize_license_metadata
from depveridian.parsers import parse_package_lock_file, parse_pyproject_file
from depveridian.policies import PolicyEvaluator, load_policy_from_text
from depveridian.registries import BoundedRegistryHTTPClient
from depveridian.schemas import (
    DependencyRecord,
    Ecosystem,
    ExitCode,
    FindingCategory,
    PolicyOutcome,
    RegistryMetadata,
    SecurityFinding,
    SeverityLevel,
    VerificationStatus,
    VulnerabilityAdvisory,
)


def test_pyproject_poetry_tables_and_uv_sources(tmp_path: Path) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text(
        """
[project]
name = "poetry-uv-mix"
version = "0.1.0"
dependencies = ["my-git-dep", "my-path-dep", "my-url-dep"]

[tool.uv.sources]
my-git-dep = { git = "https://github.com/org/repo.git" }
my-path-dep = { path = "../local" }
my-url-dep = { url = "https://example.org/pkg.whl" }

[tool.poetry.dependencies]
python = "^3.12"
httpx = "^0.27.0"
custom-git = { git = "https://github.com/org/c.git" }
local-pkg = { path = "./local", optional = true }
wheel-pkg = { url = "https://example.org/w.whl" }

[tool.poetry.group.dev.dependencies]
pytest = "^8.0"
""",
        encoding="utf-8",
    )
    inv = parse_pyproject_file(pyproject, root=tmp_path)
    by_name = {r.normalized_name: r for r in inv.records}
    assert by_name["httpx"].version_constraint == "^0.27.0"
    assert by_name["custom-git"].source_url == "https://github.com/org/c.git"
    assert by_name["local-pkg"].is_optional is True
    assert by_name["pytest"].dependency_group == "dev"
    assert by_name["my-git-dep"].source_url == "https://github.com/org/repo.git"
    assert by_name["my-path-dep"].source_url == "../local"
    assert by_name["my-url-dep"].source_url == "https://example.org/pkg.whl"


def test_package_lock_v1_nested_dependencies(tmp_path: Path) -> None:
    lock = tmp_path / "package-lock.json"
    lock.write_text(
        json.dumps(
            {
                "name": "legacy-app",
                "lockfileVersion": 1,
                "dependencies": {
                    "express": {
                        "version": "4.21.2",
                        "resolved": "https://registry.npmjs.org/express/-/express-4.21.2.tgz",
                        "dependencies": {
                            "ms": {
                                "version": "2.1.3",
                                "resolved": "https://private.npm.example/ms-2.1.3.tgz",
                            }
                        },
                    },
                    "eslint": {"version": "9.0.0", "dev": True},
                },
            }
        ),
        encoding="utf-8",
    )
    inv = parse_package_lock_file(lock, root=tmp_path)
    by_name = {r.normalized_name: r for r in inv.records}
    assert by_name["express"].is_direct is True
    assert by_name["ms"].is_direct is False
    assert by_name["ms"].registry_source == "https://private.npm.example/ms-2.1.3.tgz"
    assert by_name["eslint"].dependency_group == "dev"


def test_license_edge_cases_and_unknown_actions() -> None:
    semicolon_norm = normalize_license_metadata(None, "MIT License; Apache Software License")
    assert "MIT" in semicolon_norm.identifiers
    assert "Apache-2.0" in semicolon_norm.identifiers

    weird_norm = normalize_license_metadata(None, "Custom Proprietary Agreement 1.0")
    assert weird_norm.is_ambiguous is True

    rec = DependencyRecord(
        raw_declaration="foo==1.0.0",
        raw_name="foo",
        normalized_name="foo",
        ecosystem=Ecosystem.PYPI,
        resolved_version="1.0.0",
    )
    meta = RegistryMetadata(
        package_name="foo",
        normalized_name="foo",
        ecosystem=Ecosystem.PYPI,
        status=VerificationStatus.EXISTS,
        registry_source="https://pypi.org/pypi/foo/json",
    )
    assert build_license_finding(rec, meta, unknown_action="ignore") is None
    fail_finding = build_license_finding(rec, meta, unknown_action="fail")
    assert fail_finding is not None
    assert fail_finding.policy_outcome is PolicyOutcome.FAIL


def test_risk_assessor_version_not_found_invalid_yanked_deprecated_and_advisory() -> None:
    assessor = RiskAssessor()
    rec = DependencyRecord(
        raw_declaration="demo==9.9.9",
        raw_name="demo",
        normalized_name="demo",
        ecosystem=Ecosystem.PYPI,
        resolved_version="9.9.9",
    )
    missing_ver = RegistryMetadata(
        package_name="demo",
        normalized_name="demo",
        ecosystem=Ecosystem.PYPI,
        requested_version="9.9.9",
        latest_version="1.0.0",
        status=VerificationStatus.VERSION_NOT_FOUND,
        registry_source="https://pypi.org/pypi/demo/json",
    )
    f_ver = assessor.assess_package(rec, metadata=missing_ver)
    assert f_ver[0].category is FindingCategory.MISSING_VERSION

    invalid_meta = missing_ver.model_copy(
        update={"status": VerificationStatus.INVALID_PACKAGE_NAME, "error_detail": "Bad name"}
    )
    f_inv = assessor.assess_package(rec, metadata=invalid_meta)
    assert f_inv[0].category is FindingCategory.INVALID_PACKAGE

    yanked_dep = RegistryMetadata(
        package_name="demo",
        normalized_name="demo",
        ecosystem=Ecosystem.PYPI,
        requested_version="1.0.0",
        status=VerificationStatus.EXISTS,
        is_yanked=True,
        is_deprecated=True,
        is_stale=True,
        repository_url="https://github.com/org/demo",
        registry_source="https://pypi.org/pypi/demo/json",
    )
    adv = VulnerabilityAdvisory(
        osv_id="GHSA-1234-abcd-efgh",
        ecosystem=Ecosystem.PYPI,
        package_name="demo",
        affected_version="1.0.0",
        severity_label=SeverityLevel.HIGH,
        fixed_versions=["1.0.1"],
    )
    f_combo = assessor.assess_package(rec, metadata=yanked_dep, advisories=[adv])
    cats = {f.category for f in f_combo}
    assert FindingCategory.YANKED_RELEASE in cats
    assert FindingCategory.DEPRECATED_PACKAGE in cats
    assert FindingCategory.VULNERABILITY in cats
    assert FindingCategory.INCOMPLETE_COVERAGE in cats  # is_stale=True


def test_policy_ecosystem_overrides_allowlist_and_disallowed_registry() -> None:
    cfg = load_policy_from_text(
        """
version: 1
registries:
  allowed: [pypi]
  allow_packages: [legacy-allowlisted]
typosquatting:
  enabled: true
  action: fail
ecosystems:
  pypi:
    fail_on_not_found: false
    typosquatting_action: warn
"""
    )
    evaluator = PolicyEvaluator(cfg)
    findings = [
        _make_sec_finding(
            "legacy-allowlisted",
            Ecosystem.PYPI,
            FindingCategory.VULNERABILITY,
            SeverityLevel.CRITICAL,
        ),
        _make_sec_finding(
            "missing-pypi", Ecosystem.PYPI, FindingCategory.MISSING_PACKAGE, SeverityLevel.CRITICAL
        ),
        _make_sec_finding(
            "express", Ecosystem.NPM, FindingCategory.TYPOSQUATTING, SeverityLevel.MEDIUM
        ),
    ]
    res = evaluator.evaluate_findings(findings)
    assert res.exit_code is ExitCode.POLICY_VIOLATION
    by_name = {f.normalized_name: f for f in res.findings}
    assert by_name["legacy-allowlisted"].policy_outcome is PolicyOutcome.EXEMPTED
    assert by_name["missing-pypi"].policy_outcome is PolicyOutcome.WARN
    assert by_name["express"].policy_outcome is PolicyOutcome.FAIL


def _make_sec_finding(
    name: str,
    eco: Ecosystem,
    cat: FindingCategory,
    sev: SeverityLevel,
) -> SecurityFinding:
    from depveridian.schemas import ConfidenceLevel, SignalClassification

    return SecurityFinding(
        finding_id=f"DV-{name}",
        package_name=name,
        normalized_name=name,
        ecosystem=eco,
        category=cat,
        signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
        severity=sev,
        confidence=ConfidenceLevel.HIGH,
        title="t",
        message="m",
        remediation="r",
    )


async def test_verification_offline_cache_miss(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("uncached-pkg==1.0.0\n", encoding="utf-8")

    settings = DepveridianSettings(cache_dir=tmp_path / "cache", offline=True, max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(lambda r: httpx.Response(200))
    ) as client:
        bundle = await VerificationEngine(
            settings=settings,
            http_client=client,
            cache=SQLiteCache(tmp_path / "cache"),
        ).verify_target(req)
    assert bundle.findings[0].category is FindingCategory.OPERATIONAL_FAILURE


def test_cli_scan_offline_cache_miss(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("uncached-pkg==1.0.0\n", encoding="utf-8")
    runner = CliRunner()
    res = runner.invoke(
        app,
        ["scan", str(req), "--offline", "--format", "json"],
        env={"DEPVERIDIAN_CACHE_DIR": str(tmp_path / "cache")},
    )
    assert res.exit_code == int(ExitCode.INCONCLUSIVE)
