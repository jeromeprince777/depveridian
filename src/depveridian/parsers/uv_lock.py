"""Parser for uv.lock resolved Python dependency lockfiles."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from depveridian.parsers.common import (
    build_registry_or_fallback_record,
    ensure_within_root,
    relative_display_path,
)
from depveridian.schemas import (
    DependencyInventory,
    DependencyRecord,
    DependencySourceKind,
    Ecosystem,
    SourceLocation,
    normalize_package_name,
)


def parse_uv_lock_file(
    path: Path,
    *,
    root: Path | None = None,
) -> DependencyInventory:
    """Parse resolved packages and direct/transitive flags from uv.lock."""
    effective_root = root or path.parent
    safe_path = ensure_within_root(path, effective_root)
    rel_file = relative_display_path(safe_path, effective_root)

    data = tomllib.loads(safe_path.read_text(encoding="utf-8"))
    packages = data.get("package")
    if not isinstance(packages, list):
        return DependencyInventory(root_path=effective_root.as_posix(), manifest_files=[rel_file])

    direct_names, dev_names = _collect_root_direct_sets(packages)
    records: list[DependencyRecord] = []
    location = SourceLocation(file_path=rel_file)

    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        raw_name = pkg.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            continue

        source = pkg.get("source")
        source_dict: dict[str, Any] = source if isinstance(source, dict) else {}
        if "virtual" in source_dict:
            continue

        source_kind, source_url, registry_source = _classify_uv_source(source_dict)
        norm_key = _safe_pypi_key(raw_name)
        is_direct = norm_key in direct_names or norm_key in dev_names
        group = "dev" if norm_key in dev_names and norm_key not in direct_names else "default"
        resolved_version = str(pkg["version"]) if pkg.get("version") is not None else None

        records.append(
            build_registry_or_fallback_record(
                raw_declaration=f"{raw_name}=={resolved_version}" if resolved_version else raw_name,
                raw_name=raw_name,
                ecosystem=Ecosystem.PYPI,
                resolved_version=resolved_version,
                is_direct=is_direct,
                dependency_group=group,
                source_kind=source_kind,
                source_url=source_url,
                registry_source=registry_source,
                location=location,
            )
        )

    return DependencyInventory(
        root_path=effective_root.as_posix(),
        manifest_files=[rel_file],
        records=records,
    )


def _collect_root_direct_sets(packages: list[Any]) -> tuple[set[str], set[str]]:
    direct: set[str] = set()
    dev: set[str] = set()
    for pkg in packages:
        if not isinstance(pkg, dict):
            continue
        source = pkg.get("source")
        if not isinstance(source, dict) or ("virtual" not in source and "editable" not in source):
            continue
        for dep in pkg.get("dependencies", []):
            if isinstance(dep, dict) and isinstance(dep.get("name"), str):
                direct.add(_safe_pypi_key(dep["name"]))
        dev_deps = pkg.get("dev-dependencies")
        if isinstance(dev_deps, dict):
            for group_list in dev_deps.values():
                if isinstance(group_list, list):
                    for dep in group_list:
                        if isinstance(dep, dict) and isinstance(dep.get("name"), str):
                            dev.add(_safe_pypi_key(dep["name"]))
    return direct, dev


def _classify_uv_source(
    source_dict: dict[str, Any],
) -> tuple[DependencySourceKind, str | None, str | None]:
    if "git" in source_dict:
        return DependencySourceKind.GIT, str(source_dict["git"]), None
    if "directory" in source_dict:
        return DependencySourceKind.LOCAL_PATH, str(source_dict["directory"]), None
    if "path" in source_dict:
        return DependencySourceKind.LOCAL_PATH, str(source_dict["path"]), None
    if "editable" in source_dict:
        return DependencySourceKind.EDITABLE, str(source_dict["editable"]), None
    if "url" in source_dict:
        return DependencySourceKind.DIRECT_URL, str(source_dict["url"]), None

    registry = source_dict.get("registry")
    if isinstance(registry, str) and "pypi.org" not in registry:
        return DependencySourceKind.PRIVATE_REGISTRY, None, registry
    return DependencySourceKind.REGISTRY, None, str(registry) if isinstance(registry, str) else None


def _safe_pypi_key(name: str) -> str:
    try:
        return normalize_package_name(name, Ecosystem.PYPI)
    except ValueError:
        return name.strip().lower()
