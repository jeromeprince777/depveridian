"""Security policy evaluator and exit-code mapper."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, date, datetime

from depveridian.analysis import DependencyDiffReport, VerificationBundle
from depveridian.intelligence import build_license_finding
from depveridian.policies.models import PolicyConfig, PolicyException
from depveridian.schemas import (
    ConfidenceLevel,
    Ecosystem,
    EvidenceSource,
    ExitCode,
    FindingCategory,
    PolicyOutcome,
    SecurityFinding,
    SeverityLevel,
    SignalClassification,
    make_finding_id,
    normalize_package_name,
)


@dataclass(slots=True)
class PolicyEvaluationResult:
    """Result of evaluating verification/diff findings against a trusted PolicyConfig."""

    findings: list[SecurityFinding] = field(default_factory=list)
    gate_outcome: PolicyOutcome = PolicyOutcome.PASS
    exit_code: ExitCode = ExitCode.PASSED
    expired_exceptions: list[PolicyException] = field(default_factory=list)
    policy_tampering_detected: bool = False


class PolicyEvaluator:
    """Enforce configurable YAML security rules, exceptions, privacy, and exit codes."""

    def __init__(self, policy: PolicyConfig | None = None, *, today: date | None = None) -> None:
        self._policy = policy or PolicyConfig()
        self._today = today or datetime.now(tz=UTC).date()

    def evaluate_bundle(
        self,
        bundle: VerificationBundle,
        *,
        extra_findings: list[SecurityFinding] | None = None,
    ) -> PolicyEvaluationResult:
        """Evaluate a VerificationBundle (including optional license checks) against policy."""
        combined = list(bundle.findings)
        if extra_findings:
            combined.extend(extra_findings)

        if self._policy.licenses.enabled:
            for rec in bundle.inventory.records:
                if not rec.is_public_registry_package:
                    continue
                meta = bundle.metadata_by_key.get(
                    (rec.ecosystem, rec.normalized_name, rec.resolved_version)
                )
                if meta is None:
                    continue
                lic_finding = build_license_finding(
                    rec,
                    meta,
                    allowed_licenses=self._policy.licenses.allowed,
                    denied_licenses=self._policy.licenses.denied,
                    unknown_action=self._policy.licenses.unknown_license_action,
                )
                if lic_finding is not None:
                    combined.append(lic_finding)

        return self.evaluate_findings(combined)

    def evaluate_diff(
        self,
        diff_report: DependencyDiffReport,
    ) -> PolicyEvaluationResult:
        """Evaluate a Git dependency diff against the trusted baseline policy."""
        if self._policy.dependency_changes.new_findings_only:
            findings = [*diff_report.new_findings, *diff_report.diff_findings]
        else:
            findings = [
                *diff_report.new_findings,
                *diff_report.pre_existing_findings,
                *diff_report.diff_findings,
            ]

        result = self.evaluate_findings(findings, is_diff_mode=True)
        result.policy_tampering_detected = diff_report.policy_file_changed
        return result

    def evaluate_findings(
        self,
        findings: list[SecurityFinding],
        *,
        is_diff_mode: bool = False,
    ) -> PolicyEvaluationResult:
        """Apply policy rules, active exceptions, redaction, and exit codes to findings."""
        active_exceptions, expired = _partition_exceptions(self._policy.exceptions, self._today)
        evaluated: list[SecurityFinding] = []

        for exp in expired:
            evaluated.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        exp.ecosystem,
                        FindingCategory.POLICY_VIOLATION,
                        exp.package.lower(),
                        f"expired-{exp.expires_at.isoformat()}",
                    ),
                    package_name=exp.package,
                    normalized_name=exp.package.lower(),
                    ecosystem=exp.ecosystem,
                    category=FindingCategory.POLICY_VIOLATION,
                    signal_classification=SignalClassification.POLICY_VIOLATION,
                    severity=SeverityLevel.HIGH,
                    confidence=ConfidenceLevel.HIGH,
                    title=f"Expired security exception for {exp.package}",
                    message=(
                        f"Policy exception for '{exp.package}' expired on "
                        f"{exp.expires_at.isoformat()} (reason: {exp.reason})."
                    ),
                    evidence={"expires_at": exp.expires_at.isoformat(), "reason": exp.reason},
                    evidence_sources=[EvidenceSource(name="depveridian.yaml")],
                    remediation=(
                        "Renew the documented exception with security sign-off or remediate."
                    ),
                    policy_outcome=(
                        PolicyOutcome.WARN
                        if self._policy.mode == "advisory"
                        else PolicyOutcome.FAIL
                    ),
                )
            )

        for finding in findings:
            updated = self._apply_rules_to_finding(finding, active_exceptions, is_diff_mode)
            if updated is not None:
                if self._policy.privacy.redact_private_package_names:
                    updated = _maybe_redact_private(updated)
                evaluated.append(updated)

        gate_outcome, exit_code = _compute_gate_outcome(
            evaluated,
            mode=self._policy.mode,
            fail_on_inconclusive=self._policy.gate.fail_on_inconclusive,
        )
        return PolicyEvaluationResult(
            findings=evaluated,
            gate_outcome=gate_outcome,
            exit_code=exit_code,
            expired_exceptions=expired,
        )

    def _apply_rules_to_finding(
        self,
        finding: SecurityFinding,
        active_exceptions: list[PolicyException],
        is_diff_mode: bool,
    ) -> SecurityFinding | None:
        if finding.category is FindingCategory.TYPOSQUATTING and (
            not self._policy.typosquatting.enabled or self._policy.typosquatting.action == "ignore"
        ):
            return None

        if finding.ecosystem not in self._policy.registries.allowed:
            return finding.model_copy(
                update={
                    "policy_outcome": (
                        PolicyOutcome.WARN
                        if self._policy.mode == "advisory"
                        else PolicyOutcome.FAIL
                    )
                }
            )

        if _is_package_allowlisted(
            finding.normalized_name,
            finding.ecosystem,
            self._policy.registries.allow_packages,
        ):
            return finding.model_copy(
                update={
                    "policy_outcome": PolicyOutcome.EXEMPTED,
                    "exemption_reason": "Package listed in registries.allow_packages",
                }
            )

        matching_exc = _find_matching_exception(finding, active_exceptions)
        if matching_exc is not None:
            return finding.model_copy(
                update={
                    "policy_outcome": PolicyOutcome.EXEMPTED,
                    "exemption_reason": (
                        f"{matching_exc.reason} (expires {matching_exc.expires_at.isoformat()})"
                    ),
                }
            )

        outcome = self._determine_outcome(finding, is_diff_mode=is_diff_mode)
        if self._policy.mode == "advisory" and outcome is PolicyOutcome.FAIL:
            outcome = PolicyOutcome.WARN
        return finding.model_copy(update={"policy_outcome": outcome})

    def _determine_outcome(
        self,
        finding: SecurityFinding,
        *,
        is_diff_mode: bool,
    ) -> PolicyOutcome:
        eco_override = self._policy.ecosystems.get(finding.ecosystem)
        cat = finding.category

        if cat is FindingCategory.MISSING_PACKAGE:
            fail = (
                eco_override.fail_on_not_found
                if eco_override and eco_override.fail_on_not_found is not None
                else self._policy.verification.fail_on_not_found
            )
            return PolicyOutcome.FAIL if fail else PolicyOutcome.WARN

        if cat is FindingCategory.MISSING_VERSION:
            return (
                PolicyOutcome.FAIL
                if self._policy.verification.fail_on_version_not_found
                else PolicyOutcome.WARN
            )

        if cat is FindingCategory.INVALID_PACKAGE:
            return PolicyOutcome.FAIL

        if cat is FindingCategory.PRIVATE_OR_UNVERIFIED:
            fail = (
                eco_override.fail_on_unverified
                if eco_override and eco_override.fail_on_unverified is not None
                else self._policy.verification.fail_on_unverified
            )
            return PolicyOutcome.FAIL if fail else PolicyOutcome.WARN

        if cat is FindingCategory.OPERATIONAL_FAILURE:
            return PolicyOutcome.INCONCLUSIVE

        if cat is FindingCategory.VULNERABILITY:
            fail_sevs = (
                eco_override.vulnerabilities_fail_on
                if eco_override and eco_override.vulnerabilities_fail_on is not None
                else self._policy.vulnerabilities.fail_on
            )
            if (
                is_diff_mode
                and self._policy.dependency_changes.fail_on_new_high_severity
                and (finding.severity in {SeverityLevel.CRITICAL, SeverityLevel.HIGH})
            ):
                return PolicyOutcome.FAIL
            return PolicyOutcome.FAIL if finding.severity in fail_sevs else PolicyOutcome.WARN

        if cat is FindingCategory.TYPOSQUATTING:
            action = (
                eco_override.typosquatting_action
                if eco_override and eco_override.typosquatting_action is not None
                else self._policy.typosquatting.action
            )
            return PolicyOutcome.FAIL if action == "fail" else PolicyOutcome.WARN

        if cat is FindingCategory.LOCKFILE_DRIFT:
            return (
                PolicyOutcome.FAIL
                if self._policy.dependency_changes.require_lockfile_update
                else PolicyOutcome.WARN
            )

        if cat is FindingCategory.POLICY_VIOLATION:
            return PolicyOutcome.FAIL

        return finding.policy_outcome


def _partition_exceptions(
    exceptions: list[PolicyException],
    today: date,
) -> tuple[list[PolicyException], list[PolicyException]]:
    active: list[PolicyException] = []
    expired: list[PolicyException] = []
    for exc in exceptions:
        if exc.expires_at < today:
            expired.append(exc)
        else:
            active.append(exc)
    return active, expired


def _is_package_allowlisted(
    norm_name: str,
    ecosystem: Ecosystem,
    allow_packages: list[str],
) -> bool:
    for item in allow_packages:
        try:
            if normalize_package_name(item, ecosystem) == norm_name:
                return True
        except ValueError:
            if item.strip().lower() == norm_name:
                return True
    return False


def _find_matching_exception(
    finding: SecurityFinding,
    active_exceptions: list[PolicyException],
) -> PolicyException | None:
    for exc in active_exceptions:
        if exc.ecosystem is not finding.ecosystem:
            continue
        try:
            exc_norm = normalize_package_name(exc.package, exc.ecosystem)
        except ValueError:
            exc_norm = exc.package.strip().lower()
        if exc_norm != finding.normalized_name:
            continue
        if exc.categories and finding.category not in exc.categories:
            continue
        return exc
    return None


def _maybe_redact_private(finding: SecurityFinding) -> SecurityFinding:
    if finding.category is not FindingCategory.PRIVATE_OR_UNVERIFIED:
        return finding
    redacted_label = f"[redacted-{finding.ecosystem.value}-private-package]"
    return finding.model_copy(
        update={
            "package_name": redacted_label,
            "normalized_name": redacted_label,
            "purl": None,
            "title": f"Private or unverified dependency: {redacted_label}",
            "message": (
                "Private package matched internal pattern; name redacted per privacy policy."
            ),
        }
    )


def _compute_gate_outcome(
    findings: list[SecurityFinding],
    *,
    mode: str,
    fail_on_inconclusive: bool,
) -> tuple[PolicyOutcome, ExitCode]:
    if mode == "advisory":
        return PolicyOutcome.PASS, ExitCode.PASSED

    has_fail = any(f.policy_outcome is PolicyOutcome.FAIL for f in findings)
    if has_fail:
        return PolicyOutcome.FAIL, ExitCode.POLICY_VIOLATION

    has_inconclusive = any(f.policy_outcome is PolicyOutcome.INCONCLUSIVE for f in findings)
    if has_inconclusive and fail_on_inconclusive:
        return PolicyOutcome.INCONCLUSIVE, ExitCode.INCONCLUSIVE

    return PolicyOutcome.PASS, ExitCode.PASSED
