"""Build structured ScanReport objects from verification and policy results."""

from __future__ import annotations

from depveridian import __version__
from depveridian.analysis import DependencyDiffReport, VerificationBundle
from depveridian.policies import PolicyEvaluationResult
from depveridian.schemas import (
    ScanReport,
    ScanSummary,
    SeverityLevel,
    VerificationStatus,
)


def build_scan_report(
    *,
    target: str,
    bundle: VerificationBundle | None = None,
    diff_report: DependencyDiffReport | None = None,
    evaluation: PolicyEvaluationResult,
) -> ScanReport:
    """Assemble a versioned ScanReport from verification/diff and policy results."""
    total = 0
    verified = 0
    missing = 0
    unverified = 0
    coverage_notes: list[str] = []

    if bundle is not None:
        total = len(bundle.inventory.records)
        for rec in bundle.inventory.records:
            meta = bundle.metadata_by_key.get(
                (rec.ecosystem, rec.normalized_name, rec.resolved_version)
            )
            if meta is None:
                unverified += 1
            elif meta.status is VerificationStatus.EXISTS:
                verified += 1
            elif meta.status in {
                VerificationStatus.NOT_FOUND,
                VerificationStatus.VERSION_NOT_FOUND,
            }:
                missing += 1
            else:
                unverified += 1
        if bundle.inventory.manifest_files:
            coverage_notes.append(
                f"Parsed {len(bundle.inventory.manifest_files)} manifest/lockfile(s): "
                + ", ".join(bundle.inventory.manifest_files)
            )
        if bundle.inventory.unparsed_entries:
            coverage_notes.append(
                f"{len(bundle.inventory.unparsed_entries)} manifest line(s) could not be parsed."
            )

    if diff_report is not None:
        total = len(diff_report.head_inventory.records)
        coverage_notes.append(
            f"Compared Git revisions '{diff_report.base_ref}' -> '{diff_report.head_ref}'."
        )
        coverage_notes.extend(diff_report.summary_bullets)

    sev_counts: dict[SeverityLevel, int] = {}
    for finding in evaluation.findings:
        sev_counts[finding.severity] = sev_counts.get(finding.severity, 0) + 1

    limitations = [
        "Registry existence and zero known OSV advisories do not guarantee a package is benign.",
        "Dependency scanning is read-only and never executes install hooks or target code.",
    ]

    return ScanReport(
        tool_version=__version__,
        target=target,
        gate_outcome=evaluation.gate_outcome,
        exit_code=evaluation.exit_code,
        summary=ScanSummary(
            total_dependencies=total,
            verified_dependencies=verified,
            missing_dependencies=missing,
            unverified_dependencies=unverified,
            findings_by_severity=sev_counts,
        ),
        findings=evaluation.findings,
        coverage_notes=coverage_notes,
        limitations=limitations,
    )
