"""Parser for JavaScript/TypeScript package.json manifests."""

from __future__ import annotations

import json
import re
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

_EXACT_SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$")


def parse_package_json_file(
    path: Path,
    *,
    root: Path | None = None,
) -> DependencyInventory:
    """Parse direct dependency declarations from package.json using stdlib json."""
    effective_root = root or path.parent
    safe_path = ensure_within_root(path, effective_root)
    rel_file = relative_display_path(safe_path, effective_root)

    data = json.loads(safe_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"Expected JSON object in {rel_file}")

    peer_meta = data.get("peerDependenciesMeta")
    peer_meta_dict: dict[str, Any] = peer_meta if isinstance(peer_meta, dict) else {}

    records: list[DependencyRecord] = []
    location = SourceLocation(file_path=rel_file)

    section_map = (
        ("dependencies", "default", False),
        ("devDependencies", "dev", False),
        ("optionalDependencies", "optional", True),
        ("peerDependencies", "peer", False),
    )

    for section_key, group_name, default_optional in section_map:
        deps = data.get(section_key)
        if not isinstance(deps, dict):
            continue
        for pkg_name, raw_spec in deps.items():
            if not isinstance(pkg_name, str) or not isinstance(raw_spec, str):
                continue

            is_optional = default_optional
            if section_key == "peerDependencies":
                meta = peer_meta_dict.get(pkg_name)
                if isinstance(meta, dict):
                    is_optional = bool(meta.get("optional", False))

            source_kind, source_url, resolved_version, constraint = _classify_npm_spec(raw_spec)
            records.append(
                build_registry_or_fallback_record(
                    raw_declaration=f'"{pkg_name}": "{raw_spec}"',
                    raw_name=pkg_name,
                    ecosystem=Ecosystem.NPM,
                    version_constraint=constraint,
                    resolved_version=resolved_version,
                    is_direct=True,
                    dependency_group=group_name,
                    source_kind=source_kind,
                    source_url=source_url,
                    is_optional=is_optional,
                    location=location,
                )
            )

    return DependencyInventory(
        root_path=effective_root.as_posix(),
        manifest_files=[rel_file],
        records=records,
    )


def _classify_npm_spec(
    raw_spec: str,
) -> tuple[DependencySourceKind, str | None, str | None, str]:
    spec = raw_spec.strip()
    lowered = spec.lower()

    if lowered.startswith("workspace:"):
        return DependencySourceKind.WORKSPACE, spec, None, spec
    if lowered.startswith(("file:", "link:")):
        return DependencySourceKind.LOCAL_PATH, spec, None, spec
    if lowered.startswith(("git+", "git://", "github:", "gitlab:", "bitbucket:")):
        return DependencySourceKind.GIT, spec, None, spec
    if lowered.startswith(("http://", "https://")):
        return DependencySourceKind.DIRECT_URL, spec, None, spec

    resolved = spec if _EXACT_SEMVER_RE.match(spec) else None
    return DependencySourceKind.REGISTRY, None, resolved, spec
