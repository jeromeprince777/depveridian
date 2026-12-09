"""Unit tests for Depveridian Pydantic schemas and package identity normalization."""

from __future__ import annotations

from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from depveridian.schemas import (
    SCHEMA_VERSION,
    ConfidenceLevel,
    DependencyInventory,
    DependencyRecord,
    DependencySourceKind,
    Ecosystem,
    EvidenceSource,
    ExitCode,
    FindingCategory,
    PackageIdentity,
    PolicyOutcome,
    RegistryMetadata,
    ScanReport,
    ScanSummary,
    SecurityFinding,
    SeverityLevel,
    SignalClassification,
    SimilarityMatch,
    SourceLocation,
    VerificationStatus,
    VulnerabilityAdvisory,
    is_valid_package_name,
    make_finding_id,
    normalize_package_name,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("requests", "requests"),
        ("PyYAML", "pyyaml"),
        ("zope.interface", "zope-interface"),
        ("foo_bar..baz--qux", "foo-bar-baz-qux"),
        ("  FastAPI  ", "fastapi"),
    ],
)
def test_pypi_name_normalization(raw: str, expected: str) -> None:
    assert normalize_package_name(raw, Ecosystem.PYPI) == expected
    ident = PackageIdentity.from_name(raw, Ecosystem.PYPI, version="1.2.3")
    assert ident.normalized_name == expected
    assert ident.namespace is None
    assert ident.purl == f"pkg:pypi/{expected}@1.2.3"


def test_npm_scoped_and_unscoped_identity() -> None:
    scoped = PackageIdentity.from_name("@types/node", Ecosystem.NPM, version="22.1.0")
    assert scoped.normalized_name == "@types/node"
    assert scoped.namespace == "@types"
    assert scoped.name == "node"
    assert scoped.purl == "pkg:npm/%40types/node@22.1.0"

    unscoped = PackageIdentity.from_name("express", Ecosystem.NPM)
    assert unscoped.namespace is None
    assert unscoped.name == "express"
    assert unscoped.purl == "pkg:npm/express"

    single = PackageIdentity.from_name("q", Ecosystem.NPM)
    assert single.normalized_name == "q"


@pytest.mark.parametrize(
    ("ecosystem", "bad_name"),
    [
        (Ecosystem.PYPI, ""),
        (Ecosystem.PYPI, "   "),
        (Ecosystem.PYPI, "../evil"),
        (Ecosystem.PYPI, "-leading"),
        (Ecosystem.PYPI, "bad name"),
        (Ecosystem.PYPI, "pkg$name"),
        (Ecosystem.NPM, ""),
        (Ecosystem.NPM, ".leading-dot"),
        (Ecosystem.NPM, "_leading-underscore"),
        (Ecosystem.NPM, "@scope/"),
        (Ecosystem.NPM, "@bad..scope/pkg"),
        (Ecosystem.NPM, "UpperCasePkg"),
        (Ecosystem.NPM, "bad name"),
        (Ecosystem.NPM, "a" * 215),
    ],
)
def test_invalid_package_names_rejected(ecosystem: Ecosystem, bad_name: str) -> None:
    assert not is_valid_package_name(bad_name, ecosystem)
    with pytest.raises(ValueError):
        normalize_package_name(bad_name, ecosystem)


def test_dependency_inventory_and_source_classification() -> None:
    ident = PackageIdentity.from_name("PyYAML", Ecosystem.PYPI, version="6.0.2")
    registry_rec = DependencyRecord(
        identity=ident,
        raw_declaration="PyYAML==6.0.2",
        raw_name="PyYAML",
        normalized_name="pyyaml",
        ecosystem=Ecosystem.PYPI,
        version_constraint="==6.0.2",
        resolved_version="6.0.2",
        location=SourceLocation(file_path="requirements.txt", line=4),
        purl=ident.purl,
    )
    git_rec = DependencyRecord(
        raw_declaration="my-lib @ git+https://github.com/org/repo.git@main",
        raw_name="my-lib",
        normalized_name="my-lib",
        ecosystem=Ecosystem.PYPI,
        source_kind=DependencySourceKind.GIT,
        source_url="https://github.com/org/repo.git@main",
    )
    assert registry_rec.is_public_registry_package is True
    assert git_rec.is_public_registry_package is False

    inv = DependencyInventory(
        root_path=".",
        manifest_files=["requirements.txt"],
        records=[registry_rec, git_rec],
    )
    assert inv.schema_version == SCHEMA_VERSION
    assert len(inv.records) == 2


def test_registry_metadata_and_advisory_models() -> None:
    meta = RegistryMetadata(
        package_name="requests",
        normalized_name="requests",
        ecosystem=Ecosystem.PYPI,
        requested_version="2.32.3",
        status=VerificationStatus.EXISTS,
        available_versions=["2.32.2", "2.32.3"],
        latest_version="2.32.3",
        registry_source="https://pypi.org",
    )
    assert meta.status is VerificationStatus.EXISTS
    assert meta.from_cache is False

    advisory = VulnerabilityAdvisory(
        osv_id="GHSA-xxxx-yyyy-zzzz",
        aliases=["CVE-2025-0001"],
        ecosystem=Ecosystem.PYPI,
        package_name="requests",
        affected_version="2.31.0",
        severity_label=SeverityLevel.MEDIUM,
        withdrawn_at=datetime(2026, 1, 1, tzinfo=UTC),
    )
    assert advisory.cvss_score is None
    assert advisory.is_withdrawn is True


def test_similarity_finding_and_report_roundtrip() -> None:
    sim = SimilarityMatch(
        inspected_package="reqeusts",
        target_package="requests",
        ecosystem=Ecosystem.PYPI,
        similarity_score=0.92,
        matching_method="damerau_levenshtein",
        confidence=ConfidenceLevel.MEDIUM,
        recommended_action="Verify spelling against intended PyPI package 'requests'.",
    )
    assert sim.similarity_score == 0.92

    with pytest.raises(ValidationError):
        SimilarityMatch(
            inspected_package="a",
            target_package="b",
            ecosystem=Ecosystem.PYPI,
            similarity_score=1.5,
            matching_method="ratio",
            confidence=ConfidenceLevel.LOW,
            recommended_action="Check.",
        )

    fid_a = make_finding_id(Ecosystem.PYPI, FindingCategory.MISSING_PACKAGE, "reqeusts", "1.0.0")
    fid_b = make_finding_id(Ecosystem.PYPI, FindingCategory.MISSING_PACKAGE, "reqeusts", "1.0.0")
    assert fid_a == fid_b
    assert fid_a.startswith("DV-PYPI-MISSING-PACKAGE-")

    finding = SecurityFinding(
        finding_id=fid_a,
        package_name="reqeusts",
        normalized_name="reqeusts",
        ecosystem=Ecosystem.PYPI,
        requested_version="1.0.0",
        category=FindingCategory.MISSING_PACKAGE,
        signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
        severity=SeverityLevel.CRITICAL,
        confidence=ConfidenceLevel.HIGH,
        title="Package not found in public PyPI registry",
        message=(
            "Package not found in the configured public registry. Verify whether this is a "
            "private dependency, spelling error or hallucinated recommendation."
        ),
        evidence_sources=[
            EvidenceSource(name="PyPI JSON API", url="https://pypi.org/pypi/reqeusts/json")
        ],
        affected_file="requirements.txt",
        affected_line=2,
        remediation="Verify the package name or configure a private registry if internal.",
        policy_outcome=PolicyOutcome.FAIL,
    )
    report = ScanReport(
        tool_version="0.1.0",
        target="requirements.txt",
        gate_outcome=PolicyOutcome.FAIL,
        exit_code=ExitCode.POLICY_VIOLATION,
        summary=ScanSummary(total_dependencies=1, missing_dependencies=1),
        findings=[finding],
    )
    serialized = report.model_dump_json()
    restored = ScanReport.model_validate_json(serialized)
    assert restored.exit_code == ExitCode.POLICY_VIOLATION
    assert restored.findings[0].finding_id == fid_a
    assert int(ExitCode.PASSED) == 0
    assert int(ExitCode.INCONCLUSIVE) == 2
    assert int(ExitCode.INVALID_INPUT) == 3
    assert int(ExitCode.OPERATIONAL_FAILURE) == 4
