"""Unit tests for YAML security policy loader, exceptions, redaction, and exit codes."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from depveridian.policies import (
    PolicyConfigError,
    PolicyEvaluator,
    load_policy_file,
    load_policy_from_text,
)
from depveridian.schemas import (
    ConfidenceLevel,
    Ecosystem,
    ExitCode,
    FindingCategory,
    PolicyOutcome,
    SecurityFinding,
    SeverityLevel,
    SignalClassification,
)


def _finding(
    name: str,
    category: FindingCategory,
    severity: SeverityLevel,
    *,
    ecosystem: Ecosystem = Ecosystem.PYPI,
) -> SecurityFinding:
    return SecurityFinding(
        finding_id=f"DV-TEST-{name}",
        package_name=name,
        normalized_name=name.lower(),
        ecosystem=ecosystem,
        category=category,
        signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
        severity=severity,
        confidence=ConfidenceLevel.HIGH,
        title=f"{category.value}: {name}",
        message="Test finding",
        remediation="Fix it.",
    )


def test_load_policy_yaml_and_reject_unsafe_or_missing_reason(tmp_path: Path) -> None:
    policy_path = tmp_path / "depveridian.yaml"
    policy_path.write_text(
        """
version: 1
mode: strict
registries:
  allowed: [pypi, npm]
exceptions:
  - package: legacy-pkg
    ecosystem: pypi
    reason: "Approved legacy vendor integration (SEC-200)"
    expires_at: "2027-01-15"
""",
        encoding="utf-8",
    )
    cfg = load_policy_file(policy_path)
    assert cfg.version == 1
    assert cfg.exceptions[0].package == "legacy-pkg"

    with pytest.raises(PolicyConfigError):
        load_policy_from_text("!!python/object/apply:os.system ['echo hi']")

    with pytest.raises(PolicyConfigError):
        load_policy_from_text(
            """
version: 1
exceptions:
  - package: bad-exc
    ecosystem: pypi
    reason: "no"
    expires_at: "2027-01-01"
"""
        )


def test_policy_evaluator_exceptions_expiry_advisory_and_inconclusive() -> None:
    cfg = load_policy_from_text(
        """
version: 1
mode: strict
exceptions:
  - package: active-exempt
    ecosystem: pypi
    reason: "Temporary migration window approved"
    expires_at: "2027-01-01"
  - package: expired-exempt
    ecosystem: pypi
    reason: "Old temporary waiver"
    expires_at: "2025-01-01"
"""
    )
    evaluator = PolicyEvaluator(cfg, today=date(2026, 12, 9))
    res = evaluator.evaluate_findings(
        [
            _finding("active-exempt", FindingCategory.VULNERABILITY, SeverityLevel.HIGH),
            _finding("expired-exempt", FindingCategory.VULNERABILITY, SeverityLevel.HIGH),
        ]
    )
    assert res.exit_code is ExitCode.POLICY_VIOLATION
    assert len(res.expired_exceptions) == 1
    exempted = next(f for f in res.findings if f.normalized_name == "active-exempt")
    assert exempted.policy_outcome is PolicyOutcome.EXEMPTED

    # Advisory mode downgrades FAIL to WARN and returns PASSED
    advisory_cfg = cfg.model_copy(update={"mode": "advisory", "exceptions": []})
    adv_res = PolicyEvaluator(advisory_cfg, today=date(2026, 12, 9)).evaluate_findings(
        [_finding("bad-pkg", FindingCategory.MISSING_PACKAGE, SeverityLevel.CRITICAL)]
    )
    assert adv_res.exit_code is ExitCode.PASSED
    assert adv_res.findings[0].policy_outcome is PolicyOutcome.WARN

    # Inconclusive gate mapping
    inc_res = PolicyEvaluator(load_policy_from_text("version: 1\n")).evaluate_findings(
        [_finding("flaky", FindingCategory.OPERATIONAL_FAILURE, SeverityLevel.UNKNOWN)]
    )
    assert inc_res.exit_code is ExitCode.INCONCLUSIVE
    assert inc_res.gate_outcome is PolicyOutcome.INCONCLUSIVE


def test_privacy_redaction_of_private_package_names() -> None:
    cfg = load_policy_from_text(
        """
version: 1
privacy:
  redact_private_package_names: true
verification:
  fail_on_unverified: false
"""
    )
    res = PolicyEvaluator(cfg).evaluate_findings(
        [_finding("acme-secret-core", FindingCategory.PRIVATE_OR_UNVERIFIED, SeverityLevel.MEDIUM)]
    )
    assert res.exit_code is ExitCode.PASSED
    assert "acme-secret-core" not in res.findings[0].package_name
    assert res.findings[0].package_name == "[redacted-pypi-private-package]"
