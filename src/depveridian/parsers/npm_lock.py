"""Parser for npm package-lock.json (v1, v2, and v3) lockfiles."""

from __future__ import annotations

import json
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
)

_PUBLIC_NPM_HOST = "https://registry.npmjs.org/"


def parse_package_lock_file(
    path: Path,
    *,
    root: Path | None = None,
) -> DependencyInventory:
    """Parse resolved npm dependencies from package-lock.json."""
    effective_root = root or path.parent
    safe_path = ensure_within_root(path, effective_root)
    rel_file = relative_display_path(safe_path, effective_root)

    data = json.loads(safe_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {rel_file}")

    location = SourceLocation(file_path=rel_file)
    packages = data.get("packages")
    if isinstance(packages, dict):
        records = _parse_v2_v3_packages(packages, location=location)
    elif isinstance(data.get("dependencies"), dict):
        records = _parse_v1_dependencies(data["dependencies"], is_direct=True, location=location)
    else:
        records = []

    return DependencyInventory(
        root_path=effective_root.as_posix(),
        manifest_files=[rel_file],
        records=records,
    )


def _parse_v2_v3_packages(
    packages: dict[str, Any],
    *,
    location: SourceLocation,
) -> list[DependencyRecord]:
    root_entry = packages.get("")
    root_dict: dict[str, Any] = root_entry if isinstance(root_entry, dict) else {}
    direct_default = _keys_of(root_dict.get("dependencies"))
    direct_dev = _keys_of(root_dict.get("devDependencies"))
    direct_opt = _keys_of(root_dict.get("optionalDependencies"))
    direct_peer = _keys_of(root_dict.get("peerDependencies"))

    records: list[DependencyRecord] = []
    for pkg_path, entry in packages.items():
        if pkg_path == "" or not isinstance(entry, dict):
            continue
        pkg_name = _extract_package_name_from_node_modules_path(pkg_path)
        if not pkg_name:
            continue

        is_top_level = pkg_path.count("node_modules/") == 1
        is_direct = is_top_level and (
            pkg_name in direct_default
            or pkg_name in direct_dev
            or pkg_name in direct_opt
            or pkg_name in direct_peer
        )

        group = "default"
        if entry.get("dev") or pkg_name in direct_dev:
            group = "dev"
        elif entry.get("optional") or pkg_name in direct_opt:
            group = "optional"
        elif pkg_name in direct_peer:
            group = "peer"

        resolved_ver = str(entry["version"]) if entry.get("version") is not None else None
        source_kind, source_url, reg_source = _classify_lock_entry(entry)

        records.append(
            build_registry_or_fallback_record(
                raw_declaration=f"{pkg_name}@{resolved_ver}" if resolved_ver else pkg_name,
                raw_name=pkg_name,
                ecosystem=Ecosystem.NPM,
                resolved_version=resolved_ver,
                is_direct=is_direct,
                dependency_group=group,
                source_kind=source_kind,
                source_url=source_url,
                registry_source=reg_source,
                is_optional=bool(entry.get("optional", False)),
                location=location,
            )
        )
    return records


def _parse_v1_dependencies(
    deps: dict[str, Any],
    *,
    is_direct: bool,
    location: SourceLocation,
) -> list[DependencyRecord]:
    records: list[DependencyRecord] = []
    for pkg_name, entry in deps.items():
        if not isinstance(entry, dict):
            continue
        resolved_ver = str(entry["version"]) if entry.get("version") is not None else None
        source_kind, source_url, reg_source = _classify_lock_entry(entry)
        group = "dev" if entry.get("dev") else ("optional" if entry.get("optional") else "default")

        records.append(
            build_registry_or_fallback_record(
                raw_declaration=f"{pkg_name}@{resolved_ver}" if resolved_ver else pkg_name,
                raw_name=str(pkg_name),
                ecosystem=Ecosystem.NPM,
                resolved_version=resolved_ver,
                is_direct=is_direct,
                dependency_group=group,
                source_kind=source_kind,
                source_url=source_url,
                registry_source=reg_source,
                is_optional=bool(entry.get("optional", False)),
                location=location,
            )
        )
        nested = entry.get("dependencies")
        if isinstance(nested, dict):
            records.extend(_parse_v1_dependencies(nested, is_direct=False, location=location))
    return records


def _extract_package_name_from_node_modules_path(pkg_path: str) -> str | None:
    marker = "node_modules/"
    idx = pkg_path.rfind(marker)
    if idx == -1:
        return None
    tail = pkg_path[idx + len(marker) :].strip("/")
    return tail or None


def _classify_lock_entry(
    entry: dict[str, Any],
) -> tuple[DependencySourceKind, str | None, str | None]:
    if entry.get("link"):
        return DependencySourceKind.WORKSPACE, _as_str(entry.get("resolved")), None
    resolved_url = _as_str(entry.get("resolved"))
    version_field = _as_str(entry.get("version"))
    if version_field and version_field.startswith(("git+", "file:", "http://", "https://")):
        kind = (
            DependencySourceKind.GIT
            if version_field.startswith("git+")
            else (
                DependencySourceKind.LOCAL_PATH
                if version_field.startswith("file:")
                else DependencySourceKind.DIRECT_URL
            )
        )
        return kind, version_field, None
    if resolved_url:
        if resolved_url.startswith(("git+", "git://")):
            return DependencySourceKind.GIT, resolved_url, None
        if resolved_url.startswith("file:"):
            return DependencySourceKind.LOCAL_PATH, resolved_url, None
        if resolved_url.startswith(_PUBLIC_NPM_HOST):
            return DependencySourceKind.REGISTRY, None, "https://registry.npmjs.org"
        if resolved_url.startswith(("http://", "https://")):
            return DependencySourceKind.PRIVATE_REGISTRY, resolved_url, resolved_url
    return DependencySourceKind.REGISTRY, None, None


def _keys_of(raw: Any) -> set[str]:
    if isinstance(raw, dict):
        return {str(k) for k in raw}
    return set()


def _as_str(raw: Any) -> str | None:
    return raw.strip() if isinstance(raw, str) and raw.strip() else None
