"""SPDX license expression normalization and compliance evaluation."""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from depveridian.schemas import (
    ConfidenceLevel,
    DependencyRecord,
    EvidenceSource,
    FindingCategory,
    PolicyOutcome,
    RegistryMetadata,
    SecurityFinding,
    SeverityLevel,
    SignalClassification,
    make_finding_id,
)

LICENSE_DISCLAIMER = (
    "License identification relies on package metadata and is informational only; "
    "consult legal counsel for definitive license compatibility determinations."
)

_CANONICAL_SPDX_MAP: dict[str, str] = {
    "mit": "MIT",
    "mit license": "MIT",
    "license :: osi approved :: mit license": "MIT",
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "license :: osi approved :: apache software license": "Apache-2.0",
    "bsd-3-clause": "BSD-3-Clause",
    "3-clause bsd license": "BSD-3-Clause",
    "bsd 3-clause": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "2-clause bsd license": "BSD-2-Clause",
    "bsd 2-clause": "BSD-2-Clause",
    "bsd": "BSD-AMBIGUOUS",
    "bsd license": "BSD-AMBIGUOUS",
    "license :: osi approved :: bsd license": "BSD-AMBIGUOUS",
    "mpl-2.0": "MPL-2.0",
    "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "license :: osi approved :: mozilla public license 2.0 (mpl 2.0)": "MPL-2.0",
    "isc": "ISC",
    "isc license (iscl)": "ISC",
    "license :: osi approved :: isc license (iscl)": "ISC",
    "psf-2.0": "PSF-2.0",
    "python software foundation license": "PSF-2.0",
    "unlicense": "Unlicense",
    "cc0-1.0": "CC0-1.0",
    "gpl-2.0": "GPL-2.0-only",
    "gpl-2.0-only": "GPL-2.0-only",
    "gpl-2.0-or-later": "GPL-2.0-or-later",
    "gpl-3.0": "GPL-3.0-only",
    "gpl-3.0-only": "GPL-3.0-only",
    "gpl-3.0-or-later": "GPL-3.0-or-later",
    "gnu general public license v3 (gplv3)": "GPL-3.0-only",
    "license :: osi approved :: gnu general public license v3 (gplv3)": "GPL-3.0-only",
    "lgpl-2.1-only": "LGPL-2.1-only",
    "lgpl-2.1-or-later": "LGPL-2.1-or-later",
    "lgpl-3.0-only": "LGPL-3.0-only",
    "lgpl-3.0-or-later": "LGPL-3.0-or-later",
    "agpl-3.0-only": "AGPL-3.0-only",
    "agpl-3.0-or-later": "AGPL-3.0-or-later",
    "gnu affero general public license v3": "AGPL-3.0-only",
}

_TOKEN_RE = re.compile(r"\(|\)|\bAND\b|\bOR\b|\bWITH\b|[A-Za-z0-9.+_-]+")


@dataclass(frozen=True, slots=True)
class LicenseAssessment:
    """Normalized SPDX license status for a single package."""

    spdx_expression: str
    identifiers: list[str] = field(default_factory=list)
    exceptions: list[str] = field(default_factory=list)
    is_unknown: bool = False
    is_ambiguous: bool = False
    is_compliant: bool | None = None
    notes: list[str] = field(default_factory=list)


def normalize_license_metadata(
    license_expression: str | None,
    license_raw: str | None = None,
) -> LicenseAssessment:
    """Normalize package license metadata to SPDX identifiers and detect ambiguity."""
    expr_clean = license_expression.strip() if license_expression else ""
    raw_clean = license_raw.strip() if license_raw else ""

    if not expr_clean and not raw_clean:
        return LicenseAssessment(
            spdx_expression="UNKNOWN",
            is_unknown=True,
            notes=["No license metadata provided by registry or manifest."],
        )

    if expr_clean:
        parsed = _parse_spdx_expression(expr_clean)
        if parsed is not None:
            ids, exceptions = parsed
            notes: list[str] = []
            ambiguous = False
            if raw_clean and ";" not in raw_clean:
                raw_norm = _map_single_license(raw_clean)
                if raw_norm and raw_norm != "BSD-AMBIGUOUS" and raw_norm not in ids:
                    ambiguous = True
                    notes.append(
                        f"Metadata mismatch: license_expression='{expr_clean}' vs "
                        f"license_raw='{raw_clean}'."
                    )
            return LicenseAssessment(
                spdx_expression=expr_clean,
                identifiers=ids,
                exceptions=exceptions,
                is_ambiguous=ambiguous,
                notes=notes,
            )

    candidate = expr_clean or raw_clean
    if ";" in candidate:
        parts = [p.strip() for p in candidate.split(";") if p.strip()]
        mapped_parts = [_map_single_license(p) for p in parts]
        valid_parts = [m for m in mapped_parts if m is not None]
        if valid_parts and "BSD-AMBIGUOUS" not in valid_parts:
            deduped = list(dict.fromkeys(valid_parts))
            joined = " AND ".join(deduped) if len(deduped) > 1 else deduped[0]
            return LicenseAssessment(
                spdx_expression=joined,
                identifiers=deduped,
            )

    mapped = _map_single_license(candidate)
    if mapped == "BSD-AMBIGUOUS":
        return LicenseAssessment(
            spdx_expression="AMBIGUOUS",
            identifiers=["BSD"],
            is_ambiguous=True,
            notes=[f"Generic BSD label '{candidate}' does not specify 2-Clause vs 3-Clause."],
        )
    if mapped is not None:
        return LicenseAssessment(spdx_expression=mapped, identifiers=[mapped])

    return LicenseAssessment(
        spdx_expression="AMBIGUOUS",
        is_ambiguous=True,
        notes=[f"Unrecognized or non-standard license string: {candidate!r}"],
    )


def evaluate_license_compliance(
    assessment: LicenseAssessment,
    *,
    allowed_licenses: list[str] | None = None,
    denied_licenses: list[str] | None = None,
) -> LicenseAssessment:
    """Evaluate normalized SPDX license expression against allowed/denied lists."""
    allowed = {lic.strip() for lic in (allowed_licenses or []) if lic.strip()}
    denied = {lic.strip() for lic in (denied_licenses or []) if lic.strip()}

    if assessment.is_unknown or assessment.is_ambiguous:
        return LicenseAssessment(
            spdx_expression=assessment.spdx_expression,
            identifiers=assessment.identifiers,
            exceptions=assessment.exceptions,
            is_unknown=assessment.is_unknown,
            is_ambiguous=assessment.is_ambiguous,
            is_compliant=None,
            notes=assessment.notes,
        )

    compliant = _eval_expr_compliance(assessment.spdx_expression, allowed=allowed, denied=denied)
    return LicenseAssessment(
        spdx_expression=assessment.spdx_expression,
        identifiers=assessment.identifiers,
        exceptions=assessment.exceptions,
        is_unknown=False,
        is_ambiguous=False,
        is_compliant=compliant,
        notes=assessment.notes,
    )


def build_license_finding(
    record: DependencyRecord,
    metadata: RegistryMetadata,
    *,
    allowed_licenses: list[str] | None = None,
    denied_licenses: list[str] | None = None,
    unknown_action: str = "warn",
) -> SecurityFinding | None:
    """Assess license compliance and return a SecurityFinding when action or warning applies."""
    norm = normalize_license_metadata(metadata.license_expression, metadata.license_raw)
    evaluated = evaluate_license_compliance(
        norm,
        allowed_licenses=allowed_licenses,
        denied_licenses=denied_licenses,
    )
    file_path = record.location.file_path if record.location else None
    line_no = record.location.line if record.location else None

    if evaluated.is_unknown or evaluated.is_ambiguous:
        if unknown_action.lower() == "ignore":
            return None
        outcome = PolicyOutcome.FAIL if unknown_action.lower() == "fail" else PolicyOutcome.WARN
        sev = SeverityLevel.MEDIUM if outcome is PolicyOutcome.FAIL else SeverityLevel.LOW
        kind_label = "Unknown" if evaluated.is_unknown else "Ambiguous"
        return SecurityFinding(
            finding_id=make_finding_id(
                record.ecosystem,
                FindingCategory.LICENSE_POLICY,
                record.normalized_name,
                evaluated.spdx_expression,
            ),
            package_name=record.raw_name,
            normalized_name=record.normalized_name,
            purl=record.purl,
            ecosystem=record.ecosystem,
            resolved_version=record.resolved_version,
            category=FindingCategory.LICENSE_POLICY,
            signal_classification=(
                SignalClassification.POLICY_VIOLATION
                if outcome is PolicyOutcome.FAIL
                else SignalClassification.MISSING_INFORMATION
            ),
            severity=sev,
            confidence=ConfidenceLevel.MEDIUM,
            title=f"{kind_label} license metadata: {record.raw_name}",
            message=" ".join(evaluated.notes) or f"License metadata is {kind_label.lower()}.",
            evidence={
                "spdx_expression": evaluated.spdx_expression,
                "license_raw": metadata.license_raw,
            },
            evidence_sources=[
                EvidenceSource(
                    name=f"{record.ecosystem.value.upper()} Registry", url=metadata.registry_source
                )
            ],
            affected_file=file_path,
            affected_line=line_no,
            remediation="Inspect the package repository LICENSE file manually.",
            policy_outcome=outcome,
            known_limitations=[LICENSE_DISCLAIMER],
        )

    if evaluated.is_compliant is False:
        return SecurityFinding(
            finding_id=make_finding_id(
                record.ecosystem,
                FindingCategory.LICENSE_POLICY,
                record.normalized_name,
                evaluated.spdx_expression,
            ),
            package_name=record.raw_name,
            normalized_name=record.normalized_name,
            purl=record.purl,
            ecosystem=record.ecosystem,
            resolved_version=record.resolved_version,
            category=FindingCategory.LICENSE_POLICY,
            signal_classification=SignalClassification.POLICY_VIOLATION,
            severity=SeverityLevel.MEDIUM,
            confidence=ConfidenceLevel.HIGH,
            title=f"Disallowed license '{evaluated.spdx_expression}' on {record.raw_name}",
            message=(
                f"Package '{record.raw_name}' declares license '{evaluated.spdx_expression}', "
                "which is outside the configured allowed license policy."
            ),
            evidence={
                "spdx_expression": evaluated.spdx_expression,
                "identifiers": evaluated.identifiers,
                "exceptions": evaluated.exceptions,
            },
            evidence_sources=[
                EvidenceSource(
                    name=f"{record.ecosystem.value.upper()} Registry", url=metadata.registry_source
                )
            ],
            affected_file=file_path,
            affected_line=line_no,
            remediation=(
                "Replace dependency, request a documented policy exception, "
                "or review dual-licensing."
            ),
            policy_outcome=PolicyOutcome.FAIL,
            known_limitations=[LICENSE_DISCLAIMER],
        )

    return None


def _map_single_license(raw: str) -> str | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    lowered = cleaned.lower()
    if lowered in _CANONICAL_SPDX_MAP:
        return _CANONICAL_SPDX_MAP[lowered]
    for canonical in _CANONICAL_SPDX_MAP.values():
        if canonical != "BSD-AMBIGUOUS" and canonical.lower() == lowered:
            return canonical
    return None


def _parse_spdx_expression(expr: str) -> tuple[list[str], list[str]] | None:
    tokens = _TOKEN_RE.findall(expr)
    if not tokens:
        return None
    reconstructed = "".join(tokens).replace(" ", "")
    if reconstructed != expr.replace(" ", ""):
        return None

    ids: list[str] = []
    exceptions: list[str] = []
    expect_exception = False

    for tok in tokens:
        if tok in {"(", ")", "AND", "OR"}:
            expect_exception = False
            continue
        if tok == "WITH":
            expect_exception = True
            continue
        if expect_exception:
            exceptions.append(tok)
            expect_exception = False
            continue
        mapped = _map_single_license(tok)
        if mapped is None:
            return None
        if mapped not in ids:
            ids.append(mapped)

    if not ids:
        return None
    return ids, exceptions


def _eval_expr_compliance(expr: str, *, allowed: set[str], denied: set[str]) -> bool:
    tokens = _TOKEN_RE.findall(expr)
    pos = 0

    def parse_or() -> bool:
        nonlocal pos
        val = parse_and()
        while pos < len(tokens) and tokens[pos] == "OR":
            pos += 1
            rhs = parse_and()
            val = val or rhs
        return val

    def parse_and() -> bool:
        nonlocal pos
        val = parse_atom()
        while pos < len(tokens) and tokens[pos] == "AND":
            pos += 1
            rhs = parse_atom()
            val = val and rhs
        return val

    def parse_atom() -> bool:
        nonlocal pos
        if pos >= len(tokens):
            return False
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            val = parse_or()
            if pos < len(tokens) and tokens[pos] == ")":
                pos += 1
            return val
        pos += 1
        if pos + 1 < len(tokens) and tokens[pos] == "WITH":
            pos += 2  # consume WITH <exception>
        canonical = _map_single_license(tok) or tok
        if canonical in denied:
            return False
        if allowed:
            return canonical in allowed
        return True

    return parse_or()
