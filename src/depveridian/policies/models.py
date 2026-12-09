"""Pydantic models for Depveridian YAML security policies (depveridian.yaml)."""

from __future__ import annotations

from datetime import date
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from depveridian.schemas import Ecosystem, FindingCategory, SeverityLevel


class RegistriesPolicy(BaseModel):
    """Allowed ecosystems, package allowlists, and private package patterns."""

    allowed: list[Ecosystem] = Field(default_factory=lambda: [Ecosystem.PYPI, Ecosystem.NPM])
    allow_packages: list[str] = Field(default_factory=list)
    private_patterns: list[str] = Field(default_factory=list)


class VerificationPolicy(BaseModel):
    """Rules for package existence and unverified package handling."""

    fail_on_not_found: bool = True
    fail_on_version_not_found: bool = True
    fail_on_unverified: bool = True


class VulnerabilitiesPolicy(BaseModel):
    """Rules for OSV vulnerability severity gating."""

    fail_on: list[SeverityLevel] = Field(
        default_factory=lambda: [SeverityLevel.CRITICAL, SeverityLevel.HIGH]
    )
    scan_resolved_versions: bool = True

    @field_validator("fail_on", mode="before")
    @classmethod
    def _normalize_severities(cls, value: object) -> object:
        if isinstance(value, list):
            return [v.strip().upper() if isinstance(v, str) else v for v in value]
        return value


class TyposquattingPolicy(BaseModel):
    """Configuration for package-name similarity heuristics."""

    enabled: bool = True
    similarity_threshold: float = Field(default=0.90, ge=0.5, le=1.0)
    action: Literal["warn", "fail", "ignore"] = "warn"


class LicensesPolicy(BaseModel):
    """SPDX license compliance configuration."""

    enabled: bool = True
    allowed: list[str] = Field(
        default_factory=lambda: ["MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "ISC"]
    )
    denied: list[str] = Field(default_factory=list)
    unknown_license_action: Literal["warn", "fail", "ignore"] = "warn"


class DependencyChangesPolicy(BaseModel):
    """Rules specific to Git dependency diff comparisons."""

    require_lockfile_update: bool = True
    fail_on_new_high_severity: bool = True
    new_findings_only: bool = False


class PrivacyPolicy(BaseModel):
    """Privacy controls preventing source code or private name leaks."""

    transmit_source_code: bool = False
    redact_private_package_names: bool = True


class GatePolicy(BaseModel):
    """Security gate inconclusive behavior."""

    fail_on_inconclusive: bool = True


class EcosystemPolicyOverride(BaseModel):
    """Optional ecosystem-specific overrides."""

    fail_on_not_found: bool | None = None
    fail_on_unverified: bool | None = None
    vulnerabilities_fail_on: list[SeverityLevel] | None = None
    typosquatting_action: Literal["warn", "fail", "ignore"] | None = None

    @field_validator("vulnerabilities_fail_on", mode="before")
    @classmethod
    def _normalize_severities(cls, value: object) -> object:
        if isinstance(value, list):
            return [v.strip().upper() if isinstance(v, str) else v for v in value]
        return value


class PolicyException(BaseModel):
    """Time-bounded, documented security exception for a specific package."""

    package: str = Field(min_length=1)
    ecosystem: Ecosystem
    reason: str = Field(min_length=5)
    expires_at: date
    categories: list[FindingCategory] = Field(default_factory=list)

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, val: str) -> str:
        cleaned = val.strip()
        if len(cleaned) < 5:
            raise ValueError("Policy exception requires a meaningful documented reason (>=5 chars)")
        return cleaned


class PolicyConfig(BaseModel):
    """Top-level depveridian.yaml policy schema."""

    version: int = Field(default=1)
    mode: Literal["strict", "advisory"] = "strict"
    registries: RegistriesPolicy = Field(default_factory=RegistriesPolicy)
    verification: VerificationPolicy = Field(default_factory=VerificationPolicy)
    vulnerabilities: VulnerabilitiesPolicy = Field(default_factory=VulnerabilitiesPolicy)
    typosquatting: TyposquattingPolicy = Field(default_factory=TyposquattingPolicy)
    licenses: LicensesPolicy = Field(default_factory=LicensesPolicy)
    dependency_changes: DependencyChangesPolicy = Field(default_factory=DependencyChangesPolicy)
    privacy: PrivacyPolicy = Field(default_factory=PrivacyPolicy)
    gate: GatePolicy = Field(default_factory=GatePolicy)
    ecosystems: dict[Ecosystem, EcosystemPolicyOverride] = Field(default_factory=dict)
    exceptions: list[PolicyException] = Field(default_factory=list)

    @field_validator("version")
    @classmethod
    def _validate_version(cls, val: int) -> int:
        if val != 1:
            raise ValueError(f"Unsupported policy schema version: {val!r} (expected 1)")
        return val
