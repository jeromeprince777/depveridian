"""Dependency inventory and manifest provenance schemas."""

from __future__ import annotations

from pydantic import BaseModel, Field

from depveridian.schemas.enums import SCHEMA_VERSION, DependencySourceKind, Ecosystem
from depveridian.schemas.identity import PackageIdentity


class SourceLocation(BaseModel):
    """Manifest or lockfile location where a dependency was declared."""

    file_path: str = Field(min_length=1)
    line: int | None = Field(default=None, ge=1)


class DependencyRecord(BaseModel):
    """Normalized representation of one parsed dependency declaration or lockfile entry."""

    identity: PackageIdentity | None = None
    raw_declaration: str = Field(min_length=1)
    raw_name: str = Field(min_length=1)
    normalized_name: str = Field(min_length=1)
    ecosystem: Ecosystem
    version_constraint: str | None = None
    resolved_version: str | None = None
    is_direct: bool = True
    dependency_group: str = "default"
    source_kind: DependencySourceKind = DependencySourceKind.REGISTRY
    source_url: str | None = None
    registry_source: str | None = None
    platform_markers: str | None = None
    extras: list[str] = Field(default_factory=list)
    is_optional: bool = False
    location: SourceLocation | None = None
    purl: str | None = None

    @property
    def is_public_registry_package(self) -> bool:
        """Return True when the dependency targets a standard public registry."""
        return self.source_kind is DependencySourceKind.REGISTRY


class DependencyInventory(BaseModel):
    """Complete parsed inventory for a repository or manifest target."""

    schema_version: str = SCHEMA_VERSION
    root_path: str | None = None
    manifest_files: list[str] = Field(default_factory=list)
    records: list[DependencyRecord] = Field(default_factory=list)
    unparsed_entries: list[str] = Field(default_factory=list)
