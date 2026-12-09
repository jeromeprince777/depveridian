"""Shared parser helpers for path safety, PEP 508 specs, and record construction."""

from __future__ import annotations

from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from depveridian.schemas import (
    DependencyRecord,
    DependencySourceKind,
    Ecosystem,
    PackageIdentity,
    SourceLocation,
    is_valid_package_name,
)


def ensure_within_root(target: Path, root: Path) -> Path:
    """Resolve target and ensure it remains strictly contained within root."""
    resolved_root = root.resolve()
    resolved_target = target.resolve()
    if not resolved_target.is_relative_to(resolved_root):
        raise ValueError(f"Path traversal blocked: {target} escapes root {resolved_root}")
    return resolved_target


def relative_display_path(target: Path, root: Path | None) -> str:
    """Return POSIX-style relative path when under root, else normalized string."""
    if root is not None:
        try:
            return target.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            pass
    return target.as_posix()


def build_registry_or_fallback_record(
    *,
    raw_declaration: str,
    raw_name: str,
    ecosystem: Ecosystem,
    version_constraint: str | None = None,
    resolved_version: str | None = None,
    is_direct: bool = True,
    dependency_group: str = "default",
    source_kind: DependencySourceKind = DependencySourceKind.REGISTRY,
    source_url: str | None = None,
    registry_source: str | None = None,
    platform_markers: str | None = None,
    extras: list[str] | None = None,
    is_optional: bool = False,
    location: SourceLocation | None = None,
) -> DependencyRecord:
    """Build a DependencyRecord, validating package identity when syntax permits."""
    cleaned_name = raw_name.strip() or raw_declaration.strip()
    identity: PackageIdentity | None = None
    normalized_name = cleaned_name.lower()
    purl: str | None = None

    if is_valid_package_name(cleaned_name, ecosystem):
        identity = PackageIdentity.from_name(
            cleaned_name,
            ecosystem,
            version=resolved_version,
        )
        normalized_name = identity.normalized_name
        purl = identity.purl

    return DependencyRecord(
        identity=identity,
        raw_declaration=raw_declaration,
        raw_name=cleaned_name,
        normalized_name=normalized_name,
        ecosystem=ecosystem,
        version_constraint=version_constraint,
        resolved_version=resolved_version,
        is_direct=is_direct,
        dependency_group=dependency_group,
        source_kind=source_kind,
        source_url=source_url,
        registry_source=registry_source,
        platform_markers=platform_markers,
        extras=extras or [],
        is_optional=is_optional,
        location=location,
        purl=purl,
    )


def parse_pep508_spec(
    spec_text: str,
    *,
    dependency_group: str = "default",
    is_direct: bool = True,
    is_optional: bool = False,
    registry_source: str | None = None,
    location: SourceLocation | None = None,
) -> DependencyRecord | None:
    """Parse a PEP 508 requirement string using packaging.requirements.Requirement."""
    try:
        req = Requirement(spec_text)
    except InvalidRequirement:
        return None

    source_kind = (
        DependencySourceKind.PRIVATE_REGISTRY if registry_source else DependencySourceKind.REGISTRY
    )
    source_url: str | None = None
    if req.url:
        source_url = req.url
        source_kind = classify_url_source(req.url)

    specifier_str = str(req.specifier) if req.specifier else None
    resolved_version = _extract_exact_pinned_version(req)

    return build_registry_or_fallback_record(
        raw_declaration=spec_text,
        raw_name=req.name,
        ecosystem=Ecosystem.PYPI,
        version_constraint=specifier_str,
        resolved_version=resolved_version,
        is_direct=is_direct,
        dependency_group=dependency_group,
        source_kind=source_kind,
        source_url=source_url,
        registry_source=registry_source,
        platform_markers=str(req.marker) if req.marker else None,
        extras=sorted(req.extras),
        is_optional=is_optional,
        location=location,
    )


def classify_url_source(url: str) -> DependencySourceKind:
    """Classify a direct URL or VCS reference into a DependencySourceKind."""
    lowered = url.strip().lower()
    if lowered.startswith(("git+", "hg+", "svn+", "bzr+")) or lowered.endswith(".git"):
        return DependencySourceKind.GIT
    if lowered.startswith("file:"):
        return DependencySourceKind.LOCAL_PATH
    if lowered.startswith(("http://", "https://")):
        return DependencySourceKind.DIRECT_URL
    return DependencySourceKind.LOCAL_PATH


def _extract_exact_pinned_version(req: Requirement) -> str | None:
    specs = list(req.specifier)
    if len(specs) == 1 and specs[0].operator in {"==", "==="}:
        ver = specs[0].version
        if "*" not in ver:
            return ver
    return None
