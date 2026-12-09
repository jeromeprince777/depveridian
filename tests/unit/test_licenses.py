"""Unit tests for SPDX license identification and policy evaluation."""

from __future__ import annotations

from depveridian.intelligence import (
    LICENSE_DISCLAIMER,
    build_license_finding,
    evaluate_license_compliance,
    normalize_license_metadata,
)
from depveridian.schemas import (
    DependencyRecord,
    Ecosystem,
    FindingCategory,
    PolicyOutcome,
    RegistryMetadata,
    VerificationStatus,
)


def test_compound_spdx_expressions_and_exceptions() -> None:
    dual = normalize_license_metadata("MIT OR GPL-3.0-only")
    assert dual.identifiers == ["MIT", "GPL-3.0-only"]
    eval_dual = evaluate_license_compliance(
        dual, allowed_licenses=["MIT", "Apache-2.0"], denied_licenses=["GPL-3.0-only"]
    )
    assert eval_dual.is_compliant is True  # Satisfied by MIT branch

    conj = normalize_license_metadata("(MIT AND Apache-2.0) WITH LLVM-exception")
    assert "Apache-2.0" in conj.identifiers
    assert "LLVM-exception" in conj.exceptions

    strict_conj = normalize_license_metadata("MIT AND AGPL-3.0-only")
    eval_strict = evaluate_license_compliance(strict_conj, allowed_licenses=["MIT", "Apache-2.0"])
    assert eval_strict.is_compliant is False


def test_classifier_fallback_and_ambiguous_or_unknown_metadata() -> None:
    classifier = normalize_license_metadata(
        None, "License :: OSI Approved :: Apache Software License"
    )
    assert classifier.spdx_expression == "Apache-2.0"

    ambiguous_bsd = normalize_license_metadata(None, "BSD License")
    assert ambiguous_bsd.is_ambiguous is True

    conflicting = normalize_license_metadata("MIT", "Apache-2.0")
    assert conflicting.is_ambiguous is True

    unknown = normalize_license_metadata(None, None)
    assert unknown.is_unknown is True


def test_build_license_finding_includes_disclaimer() -> None:
    rec = DependencyRecord(
        raw_declaration="copyleft-pkg==1.0.0",
        raw_name="copyleft-pkg",
        normalized_name="copyleft-pkg",
        ecosystem=Ecosystem.PYPI,
        resolved_version="1.0.0",
    )
    meta = RegistryMetadata(
        package_name="copyleft-pkg",
        normalized_name="copyleft-pkg",
        ecosystem=Ecosystem.PYPI,
        status=VerificationStatus.EXISTS,
        license_expression="AGPL-3.0-only",
        registry_source="https://pypi.org/pypi/copyleft-pkg/json",
    )
    finding = build_license_finding(rec, meta, allowed_licenses=["MIT", "Apache-2.0"])
    assert finding is not None
    assert finding.category is FindingCategory.LICENSE_POLICY
    assert finding.policy_outcome is PolicyOutcome.FAIL
    assert LICENSE_DISCLAIMER in finding.known_limitations
