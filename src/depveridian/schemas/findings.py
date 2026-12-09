"""Structured security finding, provenance, and scan report schemas."""

from __future__ import annotations

import hashlib
from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field

from depveridian.schemas.enums import (
    SCHEMA_VERSION,
    ConfidenceLevel,
    Ecosystem,
    ExitCode,
    FindingCategory,
    PolicyOutcome,
    SeverityLevel,
    SignalClassification,
)
from depveridian.schemas.registry import utc_now


class EvidenceSource(BaseModel):
    """Provenance record for an intelligence or verification source."""

    name: str = Field(min_length=1)
    url: str | None = None
    retrieved_at: datetime | None = None
    is_stale: bool = False


def make_finding_id(
    ecosystem: Ecosystem,
    category: FindingCategory,
    normalized_name: str,
    qualifier: str = "",
) -> str:
    """Create a deterministic, human-readable finding identifier."""
    digest_input = f"{ecosystem.value}:{category.value}:{normalized_name}:{qualifier}"
    short_hash = hashlib.sha256(digest_input.encode("utf-8")).hexdigest()[:8].upper()
    cat_slug = category.value.upper().replace("_", "-")
    return f"DV-{ecosystem.value.upper()}-{cat_slug}-{short_hash}"


class SecurityFinding(BaseModel):
    """Versioned, evidence-backed finding shared across CLI, SDK, reports, and MCP."""

    finding_id: str = Field(min_length=1)
    schema_version: str = SCHEMA_VERSION
    package_name: str = Field(min_length=1)
    normalized_name: str = Field(min_length=1)
    purl: str | None = None
    ecosystem: Ecosystem
    requested_version: str | None = None
    resolved_version: str | None = None
    category: FindingCategory
    signal_classification: SignalClassification
    severity: SeverityLevel
    confidence: ConfidenceLevel
    title: str = Field(min_length=1)
    message: str = Field(min_length=1)
    evidence: dict[str, Any] = Field(default_factory=dict)
    evidence_sources: list[EvidenceSource] = Field(default_factory=list)
    affected_file: str | None = None
    affected_line: int | None = Field(default=None, ge=1)
    verified_at: datetime = Field(default_factory=utc_now)
    remediation: str = Field(min_length=1)
    policy_outcome: PolicyOutcome = PolicyOutcome.WARN
    exemption_reason: str | None = None
    known_limitations: list[str] = Field(default_factory=list)


class ScanSummary(BaseModel):
    """Aggregate counts across a completed scan or policy evaluation."""

    total_dependencies: int = Field(default=0, ge=0)
    verified_dependencies: int = Field(default=0, ge=0)
    missing_dependencies: int = Field(default=0, ge=0)
    unverified_dependencies: int = Field(default=0, ge=0)
    findings_by_severity: dict[SeverityLevel, int] = Field(default_factory=dict)


class ScanReport(BaseModel):
    """Top-level structured report produced by Depveridian."""

    schema_version: str = SCHEMA_VERSION
    tool_version: str = Field(min_length=1)
    generated_at: datetime = Field(default_factory=utc_now)
    target: str = Field(min_length=1)
    gate_outcome: PolicyOutcome
    exit_code: ExitCode
    summary: ScanSummary = Field(default_factory=ScanSummary)
    findings: list[SecurityFinding] = Field(default_factory=list)
    coverage_notes: list[str] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
