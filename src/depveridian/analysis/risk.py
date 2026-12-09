"""Interpretable, evidence-backed multi-signal risk assessment engine."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from depveridian.schemas import (
    ConfidenceLevel,
    DependencyRecord,
    DependencySourceKind,
    EvidenceSource,
    FindingCategory,
    PolicyOutcome,
    RegistryMetadata,
    SecurityFinding,
    SeverityLevel,
    SignalClassification,
    SimilarityMatch,
    VerificationStatus,
    VulnerabilityAdvisory,
    make_finding_id,
)

_RECENT_AGE_DAYS = 30


class RiskAssessor:
    """Convert verification, vulnerability, and similarity signals into honest findings."""

    def __init__(self, *, now: datetime | None = None) -> None:
        self._now = now or datetime.now(tz=UTC)

    def assess_package(
        self,
        record: DependencyRecord,
        *,
        metadata: RegistryMetadata | None = None,
        advisories: list[VulnerabilityAdvisory] | None = None,
        similarity_matches: list[SimilarityMatch] | None = None,
    ) -> list[SecurityFinding]:
        """Produce separated confirmed, policy, heuristic, missing, and operational findings."""
        findings: list[SecurityFinding] = []
        file_path = record.location.file_path if record.location else None
        line_no = record.location.line if record.location else None

        if not record.is_public_registry_package:
            findings.append(self._non_registry_finding(record, file_path, line_no))
            return findings

        if metadata is not None:
            findings.extend(self._assess_registry_metadata(record, metadata, file_path, line_no))

        if record.resolved_version is None and (
            metadata is None
            or metadata.status
            not in {
                VerificationStatus.NOT_FOUND,
                VerificationStatus.INVALID_PACKAGE_NAME,
                VerificationStatus.PRIVATE_OR_UNVERIFIED,
            }
        ):
            findings.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        record.ecosystem,
                        FindingCategory.INCOMPLETE_COVERAGE,
                        record.normalized_name,
                        record.version_constraint or "unresolved",
                    ),
                    package_name=record.raw_name,
                    normalized_name=record.normalized_name,
                    purl=record.purl,
                    ecosystem=record.ecosystem,
                    requested_version=record.version_constraint,
                    category=FindingCategory.INCOMPLETE_COVERAGE,
                    signal_classification=SignalClassification.MISSING_INFORMATION,
                    severity=SeverityLevel.INFO,
                    confidence=ConfidenceLevel.HIGH,
                    title=f"Unresolved version range for {record.raw_name}",
                    message=(
                        f"Dependency '{record.raw_name}' specifies "
                        f"'{record.version_constraint or 'any'}' without a resolved exact "
                        "version; exact vulnerability matching is incomplete."
                    ),
                    evidence={"version_constraint": record.version_constraint},
                    evidence_sources=[EvidenceSource(name="Manifest Parser")],
                    affected_file=file_path,
                    affected_line=line_no,
                    remediation=(
                        "Generate or scan a lockfile (uv.lock or package-lock.json) "
                        "for exact version auditing."
                    ),
                    policy_outcome=PolicyOutcome.WARN,
                    known_limitations=[
                        "Vulnerability matching against unpinned ranges is incomplete "
                        "without a lockfile."
                    ],
                )
            )

        for adv in advisories or []:
            findings.append(self._advisory_finding(record, adv, file_path, line_no))

        for match in similarity_matches or []:
            findings.append(self._similarity_finding(record, match, file_path, line_no))

        return findings

    def _non_registry_finding(
        self,
        record: DependencyRecord,
        file_path: str | None,
        line_no: int | None,
    ) -> SecurityFinding:
        if record.source_kind is DependencySourceKind.PRIVATE_REGISTRY:
            category = FindingCategory.PRIVATE_OR_UNVERIFIED
            severity = SeverityLevel.MEDIUM
            title = f"Private registry dependency: {record.raw_name}"
            msg = (
                f"Package '{record.raw_name}' is configured against non-public registry "
                f"'{record.registry_source or 'custom'}' and cannot be verified on public "
                "registries."
            )
            remediation = (
                "Verify internal artifact provenance and configure approved registry allowlists."
            )
        else:
            category = FindingCategory.UNSUPPORTED_SOURCE
            severity = SeverityLevel.INFO
            title = (
                f"Non-registry dependency source ({record.source_kind.value}): {record.raw_name}"
            )
            msg = (
                f"Dependency '{record.raw_name}' resolves from {record.source_kind.value} "
                f"({record.source_url or record.raw_declaration}) rather than a public registry."
            )
            remediation = "Review VCS, local path, or direct URL sources manually before install."

        return SecurityFinding(
            finding_id=make_finding_id(
                record.ecosystem,
                category,
                record.normalized_name,
                record.source_kind.value,
            ),
            package_name=record.raw_name,
            normalized_name=record.normalized_name,
            purl=record.purl,
            ecosystem=record.ecosystem,
            requested_version=record.version_constraint,
            resolved_version=record.resolved_version,
            category=category,
            signal_classification=SignalClassification.MISSING_INFORMATION,
            severity=severity,
            confidence=ConfidenceLevel.HIGH,
            title=title,
            message=msg,
            evidence={"source_kind": record.source_kind.value, "source_url": record.source_url},
            evidence_sources=[EvidenceSource(name="Manifest Parser")],
            affected_file=file_path,
            affected_line=line_no,
            remediation=remediation,
            policy_outcome=PolicyOutcome.WARN,
        )

    def _assess_registry_metadata(
        self,
        record: DependencyRecord,
        meta: RegistryMetadata,
        file_path: str | None,
        line_no: int | None,
    ) -> list[SecurityFinding]:
        out: list[SecurityFinding] = []
        reg_source = EvidenceSource(
            name=f"{record.ecosystem.value.upper()} Registry",
            url=meta.registry_source,
            retrieved_at=meta.verified_at,
            is_stale=meta.is_stale,
        )

        if meta.status is VerificationStatus.NOT_FOUND:
            out.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        record.ecosystem,
                        FindingCategory.MISSING_PACKAGE,
                        record.normalized_name,
                        record.resolved_version or "",
                    ),
                    package_name=record.raw_name,
                    normalized_name=record.normalized_name,
                    purl=record.purl,
                    ecosystem=record.ecosystem,
                    requested_version=record.version_constraint or meta.requested_version,
                    resolved_version=record.resolved_version,
                    category=FindingCategory.MISSING_PACKAGE,
                    signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
                    severity=SeverityLevel.CRITICAL,
                    confidence=ConfidenceLevel.HIGH,
                    title=(
                        f"Package not found in public {record.ecosystem.value} registry: "
                        f"{record.raw_name}"
                    ),
                    message=(
                        "Package not found in the configured public registry. Verify whether this "
                        "is a private dependency, spelling error or hallucinated recommendation."
                    ),
                    evidence={
                        "status": meta.status.value,
                        "registry_source": meta.registry_source,
                    },
                    evidence_sources=[reg_source],
                    affected_file=file_path,
                    affected_line=line_no,
                    remediation=(
                        "Do not install until confirmed. Check spelling, private package "
                        "configuration, or whether an AI assistant invented the package name."
                    ),
                    policy_outcome=PolicyOutcome.FAIL,
                )
            )
            return out

        if meta.status is VerificationStatus.VERSION_NOT_FOUND:
            out.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        record.ecosystem,
                        FindingCategory.MISSING_VERSION,
                        record.normalized_name,
                        meta.requested_version or "",
                    ),
                    package_name=record.raw_name,
                    normalized_name=record.normalized_name,
                    purl=record.purl,
                    ecosystem=record.ecosystem,
                    requested_version=meta.requested_version,
                    resolved_version=record.resolved_version,
                    category=FindingCategory.MISSING_VERSION,
                    signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
                    severity=SeverityLevel.HIGH,
                    confidence=ConfidenceLevel.HIGH,
                    title=(
                        f"Requested version not found: {record.raw_name}@{meta.requested_version}"
                    ),
                    message=(
                        f"Package '{record.raw_name}' exists on {record.ecosystem.value}, "
                        f"but version '{meta.requested_version}' was not found "
                        f"(latest: {meta.latest_version or 'unknown'})."
                    ),
                    evidence={
                        "requested_version": meta.requested_version,
                        "latest_version": meta.latest_version,
                    },
                    evidence_sources=[reg_source],
                    affected_file=file_path,
                    affected_line=line_no,
                    remediation=(
                        "Update the version specification "
                        f"(latest published: {meta.latest_version or 'check registry'})."
                    ),
                    policy_outcome=PolicyOutcome.FAIL,
                )
            )
            return out

        if meta.status is VerificationStatus.INVALID_PACKAGE_NAME:
            out.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        record.ecosystem,
                        FindingCategory.INVALID_PACKAGE,
                        record.normalized_name,
                    ),
                    package_name=record.raw_name,
                    normalized_name=record.normalized_name,
                    ecosystem=record.ecosystem,
                    category=FindingCategory.INVALID_PACKAGE,
                    signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
                    severity=SeverityLevel.HIGH,
                    confidence=ConfidenceLevel.HIGH,
                    title=f"Invalid {record.ecosystem.value} package name: {record.raw_name}",
                    message=meta.error_detail or f"Invalid package name syntax: {record.raw_name}",
                    evidence={"error": meta.error_detail},
                    evidence_sources=[EvidenceSource(name="Package Name Validator")],
                    affected_file=file_path,
                    affected_line=line_no,
                    remediation="Correct the malformed package identifier before installation.",
                    policy_outcome=PolicyOutcome.FAIL,
                )
            )
            return out

        if meta.status is VerificationStatus.PRIVATE_OR_UNVERIFIED:
            out.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        record.ecosystem,
                        FindingCategory.PRIVATE_OR_UNVERIFIED,
                        record.normalized_name,
                    ),
                    package_name=record.raw_name,
                    normalized_name=record.normalized_name,
                    purl=record.purl,
                    ecosystem=record.ecosystem,
                    requested_version=record.version_constraint,
                    resolved_version=record.resolved_version,
                    category=FindingCategory.PRIVATE_OR_UNVERIFIED,
                    signal_classification=SignalClassification.MISSING_INFORMATION,
                    severity=SeverityLevel.MEDIUM,
                    confidence=ConfidenceLevel.HIGH,
                    title=f"Private or unverified dependency: {record.raw_name}",
                    message=(
                        f"'{record.raw_name}' matched configured private package patterns and was "
                        "not queried against public registries."
                    ),
                    evidence={"status": meta.status.value},
                    evidence_sources=[EvidenceSource(name="Private Package Policy")],
                    affected_file=file_path,
                    affected_line=line_no,
                    remediation="Verify this package against your private artifact registry.",
                    policy_outcome=PolicyOutcome.WARN,
                )
            )
            return out

        if meta.status in {
            VerificationStatus.REGISTRY_UNAVAILABLE,
            VerificationStatus.RATE_LIMITED,
        }:
            out.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        record.ecosystem,
                        FindingCategory.OPERATIONAL_FAILURE,
                        record.normalized_name,
                        meta.status.value,
                    ),
                    package_name=record.raw_name,
                    normalized_name=record.normalized_name,
                    purl=record.purl,
                    ecosystem=record.ecosystem,
                    requested_version=record.version_constraint,
                    resolved_version=record.resolved_version,
                    category=FindingCategory.OPERATIONAL_FAILURE,
                    signal_classification=SignalClassification.OPERATIONAL_FAILURE,
                    severity=SeverityLevel.UNKNOWN,
                    confidence=ConfidenceLevel.HIGH,
                    title=(
                        f"Registry verification inconclusive ({meta.status.value}): "
                        f"{record.raw_name}"
                    ),
                    message=(
                        f"Could not verify '{record.raw_name}' due to {meta.status.value}: "
                        f"{meta.error_detail or 'operational error'}. "
                        "This is NOT evidence of hallucination."
                    ),
                    evidence={"status": meta.status.value, "error_detail": meta.error_detail},
                    evidence_sources=[reg_source],
                    affected_file=file_path,
                    affected_line=line_no,
                    remediation=(
                        "Retry verification or inspect registry connectivity and rate limits."
                    ),
                    policy_outcome=PolicyOutcome.INCONCLUSIVE,
                )
            )
            return out

        if meta.is_stale:
            out.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        record.ecosystem,
                        FindingCategory.INCOMPLETE_COVERAGE,
                        record.normalized_name,
                        "stale-cache",
                    ),
                    package_name=record.raw_name,
                    normalized_name=record.normalized_name,
                    purl=record.purl,
                    ecosystem=record.ecosystem,
                    resolved_version=record.resolved_version,
                    category=FindingCategory.INCOMPLETE_COVERAGE,
                    signal_classification=SignalClassification.MISSING_INFORMATION,
                    severity=SeverityLevel.INFO,
                    confidence=ConfidenceLevel.HIGH,
                    title=f"Stale cached registry data used for {record.raw_name}",
                    message=(
                        "Verification used expired offline cache data; results may be outdated."
                    ),
                    evidence={"from_cache": meta.from_cache, "is_stale": meta.is_stale},
                    evidence_sources=[reg_source],
                    affected_file=file_path,
                    affected_line=line_no,
                    remediation="Re-run verification online to refresh registry metadata.",
                    policy_outcome=PolicyOutcome.WARN,
                )
            )

        if meta.is_yanked:
            out.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        record.ecosystem,
                        FindingCategory.YANKED_RELEASE,
                        record.normalized_name,
                        meta.requested_version or meta.latest_version or "",
                    ),
                    package_name=record.raw_name,
                    normalized_name=record.normalized_name,
                    purl=record.purl,
                    ecosystem=record.ecosystem,
                    resolved_version=record.resolved_version or meta.requested_version,
                    category=FindingCategory.YANKED_RELEASE,
                    signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
                    severity=SeverityLevel.MEDIUM,
                    confidence=ConfidenceLevel.HIGH,
                    title=f"Yanked release detected: {record.raw_name}",
                    message=meta.yank_reason or "Release is marked yanked in the registry.",
                    evidence={"yank_reason": meta.yank_reason},
                    evidence_sources=[reg_source],
                    affected_file=file_path,
                    affected_line=line_no,
                    remediation="Upgrade or pin to a non-yanked release.",
                    policy_outcome=PolicyOutcome.WARN,
                )
            )

        if meta.is_deprecated:
            out.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        record.ecosystem,
                        FindingCategory.DEPRECATED_PACKAGE,
                        record.normalized_name,
                    ),
                    package_name=record.raw_name,
                    normalized_name=record.normalized_name,
                    purl=record.purl,
                    ecosystem=record.ecosystem,
                    resolved_version=record.resolved_version,
                    category=FindingCategory.DEPRECATED_PACKAGE,
                    signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
                    severity=SeverityLevel.MEDIUM,
                    confidence=ConfidenceLevel.HIGH,
                    title=f"Deprecated package: {record.raw_name}",
                    message=(
                        meta.deprecation_message or "Package is marked deprecated in the registry."
                    ),
                    evidence={"deprecation_message": meta.deprecation_message},
                    evidence_sources=[reg_source],
                    affected_file=file_path,
                    affected_line=line_no,
                    remediation=(
                        "Review deprecation guidance and migrate to a maintained replacement."
                    ),
                    policy_outcome=PolicyOutcome.WARN,
                )
            )

        if meta.status is VerificationStatus.EXISTS and not meta.repository_url:
            out.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        record.ecosystem,
                        FindingCategory.RISKY_METADATA,
                        record.normalized_name,
                        "missing-repo",
                    ),
                    package_name=record.raw_name,
                    normalized_name=record.normalized_name,
                    purl=record.purl,
                    ecosystem=record.ecosystem,
                    resolved_version=record.resolved_version,
                    category=FindingCategory.RISKY_METADATA,
                    signal_classification=SignalClassification.HEURISTIC_WARNING,
                    severity=SeverityLevel.LOW,
                    confidence=ConfidenceLevel.LOW,
                    title=f"Missing source repository metadata: {record.raw_name}",
                    message=(
                        f"Registry metadata for '{record.raw_name}' does not list a source "
                        "repository URL. Missing metadata alone is not proof of malicious behavior."
                    ),
                    evidence={"repository_url": None},
                    evidence_sources=[reg_source],
                    affected_file=file_path,
                    affected_line=line_no,
                    remediation=(
                        "Confirm package provenance before adopting in security-sensitive projects."
                    ),
                    policy_outcome=PolicyOutcome.WARN,
                )
            )

        target_ver = meta.requested_version or meta.latest_version
        if (
            meta.status is VerificationStatus.EXISTS
            and target_ver
            and target_ver in meta.release_timestamps
        ):
            pub_dt = meta.release_timestamps[target_ver]
            if self._now - pub_dt < timedelta(days=_RECENT_AGE_DAYS):
                out.append(
                    SecurityFinding(
                        finding_id=make_finding_id(
                            record.ecosystem,
                            FindingCategory.RISKY_METADATA,
                            record.normalized_name,
                            f"recent-{target_ver}",
                        ),
                        package_name=record.raw_name,
                        normalized_name=record.normalized_name,
                        purl=record.purl,
                        ecosystem=record.ecosystem,
                        resolved_version=target_ver,
                        category=FindingCategory.RISKY_METADATA,
                        signal_classification=SignalClassification.HEURISTIC_WARNING,
                        severity=SeverityLevel.LOW,
                        confidence=ConfidenceLevel.LOW,
                        title=(
                            f"Recently published release (<{_RECENT_AGE_DAYS}d): "
                            f"{record.raw_name}@{target_ver}"
                        ),
                        message=(
                            f"Release '{target_ver}' was published on {pub_dt.date().isoformat()}. "
                            "Recent publication alone is not proof of malicious behavior."
                        ),
                        evidence={"published_at": pub_dt.isoformat(), "version": target_ver},
                        evidence_sources=[reg_source],
                        affected_file=file_path,
                        affected_line=line_no,
                        remediation=(
                            "Verify release notes and maintainer history for unexpected new "
                            "releases."
                        ),
                        policy_outcome=PolicyOutcome.WARN,
                    )
                )

        return out

    def _advisory_finding(
        self,
        record: DependencyRecord,
        adv: VulnerabilityAdvisory,
        file_path: str | None,
        line_no: int | None,
    ) -> SecurityFinding:
        fixed_note = (
            f"Upgrade to fixed version(s): {', '.join(adv.fixed_versions)}."
            if adv.fixed_versions
            else "Review advisory references; no fixed version listed in OSV metadata."
        )
        ver_display = adv.affected_version or record.resolved_version
        default_url = f"https://osv.dev/vulnerability/{adv.osv_id}"
        return SecurityFinding(
            finding_id=make_finding_id(
                record.ecosystem,
                FindingCategory.VULNERABILITY,
                record.normalized_name,
                adv.osv_id,
            ),
            package_name=record.raw_name,
            normalized_name=record.normalized_name,
            purl=record.purl,
            ecosystem=record.ecosystem,
            resolved_version=ver_display,
            category=FindingCategory.VULNERABILITY,
            signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
            severity=adv.severity_label,
            confidence=ConfidenceLevel.HIGH,
            title=f"{adv.osv_id}: vulnerability in {record.raw_name}@{ver_display}",
            message=adv.summary or f"Known advisory {adv.osv_id} affects {record.raw_name}.",
            evidence={
                "osv_id": adv.osv_id,
                "aliases": adv.aliases,
                "fixed_versions": adv.fixed_versions,
                "cvss_vectors": adv.cvss_vectors,
            },
            evidence_sources=[
                EvidenceSource(
                    name=f"OSV ({adv.source_database})",
                    url=adv.references[0] if adv.references else default_url,
                    retrieved_at=self._now,
                )
            ],
            affected_file=file_path,
            affected_line=line_no,
            remediation=fixed_note,
            policy_outcome=(
                PolicyOutcome.FAIL
                if adv.severity_label in {SeverityLevel.CRITICAL, SeverityLevel.HIGH}
                else PolicyOutcome.WARN
            ),
            known_limitations=[
                "Advisory presence does not automatically confirm runtime exploitability "
                "in your application context."
            ],
        )

    def _similarity_finding(
        self,
        record: DependencyRecord,
        match: SimilarityMatch,
        file_path: str | None,
        line_no: int | None,
    ) -> SecurityFinding:
        return SecurityFinding(
            finding_id=make_finding_id(
                record.ecosystem,
                FindingCategory.TYPOSQUATTING,
                record.normalized_name,
                match.target_package,
            ),
            package_name=record.raw_name,
            normalized_name=record.normalized_name,
            purl=record.purl,
            ecosystem=record.ecosystem,
            requested_version=record.version_constraint,
            resolved_version=record.resolved_version,
            category=FindingCategory.TYPOSQUATTING,
            signal_classification=SignalClassification.HEURISTIC_WARNING,
            severity=SeverityLevel.MEDIUM,
            confidence=match.confidence,
            title=(
                f"Suspicious name similarity: '{record.raw_name}' "
                f"resembles '{match.target_package}'"
            ),
            message=(
                f"Package '{record.raw_name}' has {match.similarity_score:.2f} similarity to "
                f"established {record.ecosystem.value} package '{match.target_package}' "
                f"via {match.matching_method}. "
                "Similarity is a heuristic, not proof of malicious intent."
            ),
            evidence={
                "target_package": match.target_package,
                "similarity_score": match.similarity_score,
                "matching_method": match.matching_method,
                **match.supporting_metadata,
            },
            evidence_sources=[EvidenceSource(name="Depveridian Similarity Engine")],
            affected_file=file_path,
            affected_line=line_no,
            remediation=match.recommended_action,
            policy_outcome=PolicyOutcome.WARN,
            known_limitations=[
                "Name similarity is heuristic and may flag legitimate similar names."
            ],
        )
