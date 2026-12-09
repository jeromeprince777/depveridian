"""Workspace manifest discovery and unified dispatch across supported formats."""

from __future__ import annotations

import os
from pathlib import Path

from depveridian.parsers.common import ensure_within_root
from depveridian.parsers.npm_lock import parse_package_lock_file
from depveridian.parsers.package_json import parse_package_json_file
from depveridian.parsers.pyproject import parse_pyproject_file
from depveridian.parsers.requirements import parse_requirements_file
from depveridian.parsers.uv_lock import parse_uv_lock_file
from depveridian.schemas import DependencyInventory, DependencyRecord

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".ruff_cache",
        ".pytest_cache",
        "dist",
        "build",
    }
)


def is_supported_manifest_name(filename: str) -> bool:
    """Return True if filename matches a supported P0 dependency manifest or lockfile."""
    lower = filename.lower()
    if lower in {"pyproject.toml", "uv.lock", "package.json", "package-lock.json"}:
        return True
    return (lower.startswith("requirements") and lower.endswith(".txt")) or (
        lower in {"constraints.txt"}
    )


def discover_manifests(root: Path) -> list[Path]:
    """Safely discover supported dependency files inside root without following external links."""
    resolved_root = root.resolve()
    if not resolved_root.exists():
        raise FileNotFoundError(f"Target path does not exist: {root}")
    if resolved_root.is_file():
        return [resolved_root]

    discovered: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
        current_dir = Path(dirpath)
        for fname in sorted(filenames):
            if not is_supported_manifest_name(fname):
                continue
            candidate = current_dir / fname
            if candidate.is_symlink():
                try:
                    ensure_within_root(candidate, resolved_root)
                except ValueError:
                    continue
            discovered.append(candidate)
    return discovered


def parse_manifest_file(
    path: Path,
    *,
    root: Path | None = None,
) -> DependencyInventory:
    """Dispatch a single manifest or lockfile to its appropriate standard parser."""
    effective_root = root or path.parent
    safe_path = ensure_within_root(path, effective_root)
    name = safe_path.name.lower()

    if name == "pyproject.toml":
        return parse_pyproject_file(safe_path, root=effective_root)
    if name == "uv.lock":
        return parse_uv_lock_file(safe_path, root=effective_root)
    if name == "package.json":
        return parse_package_json_file(safe_path, root=effective_root)
    if name == "package-lock.json":
        return parse_package_lock_file(safe_path, root=effective_root)
    if (name.startswith("requirements") and name.endswith(".txt")) or name == "constraints.txt":
        return parse_requirements_file(safe_path, root=effective_root)

    raise ValueError(f"Unsupported manifest file format: {safe_path.name}")


def parse_target(target: Path) -> DependencyInventory:
    """Parse either a single manifest file or all discovered manifests in a directory."""
    resolved = target.resolve()
    if not resolved.exists():
        raise FileNotFoundError(f"Scan target does not exist: {target}")

    if resolved.is_file():
        return parse_manifest_file(resolved, root=resolved.parent)

    manifests = discover_manifests(resolved)
    all_records: list[DependencyRecord] = []
    manifest_files: list[str] = []
    unparsed: list[str] = []

    for manifest_path in manifests:
        inv = parse_manifest_file(manifest_path, root=resolved)
        all_records.extend(inv.records)
        for mf in inv.manifest_files:
            if mf not in manifest_files:
                manifest_files.append(mf)
        unparsed.extend(inv.unparsed_entries)

    return DependencyInventory(
        root_path=resolved.as_posix(),
        manifest_files=manifest_files,
        records=all_records,
        unparsed_entries=unparsed,
    )
