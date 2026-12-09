"""Registry metadata, vulnerability advisory, and similarity match schemas."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, Field

from depveridian.schemas.enums import (
    SCHEMA_VERSION,
    ConfidenceLevel,
    Ecosystem,
    SeverityLevel,
    VerificationStatus,
)


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(tz=UTC)


class RegistryMetadata(BaseModel):
    """Normalized metadata retrieved from a package registry adapter."""

    schema_version: str = SCHEMA_VERSION
    package_name: str = Field(min_length=1)
    normalized_name: str = Field(min_length=1)
    ecosystem: Ecosystem
    requested_version: str | None = None
    status: VerificationStatus
    available_versions: list[str] = Field(default_factory=list)
    latest_version: str | None = None
    release_timestamps: dict[str, datetime] = Field(default_factory=dict)
    description: str | None = None
    license_expression: str | None = None
    license_raw: str | None = None
    repository_url: str | None = None
    maintainers: list[str] = Field(default_factory=list)
    is_deprecated: bool = False
    deprecation_message: str | None = None
    is_yanked: bool = False
    yank_reason: str | None = None
    distribution_metadata: dict[str, Any] = Field(default_factory=dict)
    verified_at: datetime = Field(default_factory=utc_now)
    registry_source: str = Field(min_length=1)
    from_cache: bool = False
    is_stale: bool = False
    error_detail: str | None = None


class VulnerabilityAdvisory(BaseModel):
    """Normalized OSV vulnerability advisory without fabricated scores."""

    osv_id: str = Field(min_length=1)
    aliases: list[str] = Field(default_factory=list)
    ecosystem: Ecosystem
    package_name: str = Field(min_length=1)
    affected_version: str | None = None
    summary: str | None = None
    details: str | None = None
    severity_label: SeverityLevel = SeverityLevel.UNKNOWN
    cvss_vectors: list[str] = Field(default_factory=list)
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0)
    published_at: datetime | None = None
    modified_at: datetime | None = None
    withdrawn_at: datetime | None = None
    fixed_versions: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    source_database: str = "OSV"

    @property
    def is_withdrawn(self) -> bool:
        """Return True when the advisory has been withdrawn."""
        return self.withdrawn_at is not None


class SimilarityMatch(BaseModel):
    """Explainable typosquatting or name-similarity heuristic result."""

    inspected_package: str = Field(min_length=1)
    target_package: str = Field(min_length=1)
    ecosystem: Ecosystem
    similarity_score: float = Field(ge=0.0, le=1.0)
    matching_method: str = Field(min_length=1)
    supporting_metadata: dict[str, Any] = Field(default_factory=dict)
    confidence: ConfidenceLevel
    recommended_action: str = Field(min_length=1)
