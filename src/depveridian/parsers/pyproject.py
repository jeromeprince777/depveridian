"""Parser for pyproject.toml (PEP 621, PEP 735 dependency-groups, Poetry, uv.sources)."""

from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

from depveridian.parsers.common import (
    build_registry_or_fallback_record,
    ensure_within_root,
    parse_pep508_spec,
    relative_display_path,
)
from depveridian.schemas import (
    DependencyInventory,
    DependencyRecord,
    DependencySourceKind,
    Ecosystem,
    SourceLocation,
)


def parse_pyproject_file(
    path: Path,
    *,
    root: Path | None = None,
) -> DependencyInventory:
    """Parse Python dependency declarations from pyproject.toml using stdlib tomllib."""
    effective_root = root or path.parent
    safe_path = ensure_within_root(path, effective_root)
    rel_file = relative_display_path(safe_path, effective_root)

    data = tomllib.loads(safe_path.read_text(encoding="utf-8"))
    uv_sources = _extract_uv_sources(data)

    records: list[DependencyRecord] = []
    unparsed: list[str] = []
    location = SourceLocation(file_path=rel_file)

    project = data.get("project")
    if isinstance(project, dict):
        deps = project.get("dependencies")
        if isinstance(deps, list):
            _collect_pep508_list(
                deps,
                group="default",
                is_optional=False,
                uv_sources=uv_sources,
                location=location,
                records=records,
                unparsed=unparsed,
            )

        opt_deps = project.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for group_name, group_specs in opt_deps.items():
                if isinstance(group_specs, list):
                    _collect_pep508_list(
                        group_specs,
                        group=str(group_name),
                        is_optional=True,
                        uv_sources=uv_sources,
                        location=location,
                        records=records,
                        unparsed=unparsed,
                    )

    dep_groups = data.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for group_name, entries in dep_groups.items():
            resolved_specs = _resolve_pep735_group(dep_groups, str(group_name), seen=set())
            if isinstance(entries, list):
                _collect_pep508_list(
                    resolved_specs,
                    group=str(group_name),
                    is_optional=True,
                    uv_sources=uv_sources,
                    location=location,
                    records=records,
                    unparsed=unparsed,
                )

    _collect_poetry_dependencies(data, location=location, records=records)

    return DependencyInventory(
        root_path=effective_root.as_posix(),
        manifest_files=[rel_file],
        records=records,
        unparsed_entries=unparsed,
    )


def _extract_uv_sources(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    tool = data.get("tool")
    if not isinstance(tool, dict):
        return {}
    uv = tool.get("uv")
    if not isinstance(uv, dict):
        return {}
    sources = uv.get("sources")
    if not isinstance(sources, dict):
        return {}
    return {str(k).lower().replace("_", "-"): v for k, v in sources.items() if isinstance(v, dict)}


def _collect_pep508_list(
    specs: list[Any],
    *,
    group: str,
    is_optional: bool,
    uv_sources: dict[str, dict[str, Any]],
    location: SourceLocation,
    records: list[DependencyRecord],
    unparsed: list[str],
) -> None:
    for item in specs:
        if not isinstance(item, str):
            continue
        rec = parse_pep508_spec(
            item,
            dependency_group=group,
            is_direct=True,
            is_optional=is_optional,
            location=location,
        )
        if rec is None:
            unparsed.append(f"{location.file_path}: {item}")
            continue
        uv_override = uv_sources.get(rec.normalized_name)
        if uv_override:
            rec = _apply_uv_source_override(rec, uv_override)
        records.append(rec)


def _apply_uv_source_override(
    rec: DependencyRecord,
    override: dict[str, Any],
) -> DependencyRecord:
    if override.get("workspace"):
        return rec.model_copy(update={"source_kind": DependencySourceKind.WORKSPACE})
    if "git" in override:
        return rec.model_copy(
            update={
                "source_kind": DependencySourceKind.GIT,
                "source_url": str(override["git"]),
            }
        )
    if "path" in override:
        return rec.model_copy(
            update={
                "source_kind": DependencySourceKind.LOCAL_PATH,
                "source_url": str(override["path"]),
            }
        )
    if "url" in override:
        return rec.model_copy(
            update={
                "source_kind": DependencySourceKind.DIRECT_URL,
                "source_url": str(override["url"]),
            }
        )
    return rec


def _resolve_pep735_group(
    groups: dict[str, Any],
    name: str,
    *,
    seen: set[str],
) -> list[str]:
    if name in seen or name not in groups:
        return []
    seen.add(name)
    entries = groups.get(name)
    if not isinstance(entries, list):
        return []
    result: list[str] = []
    for entry in entries:
        if isinstance(entry, str):
            result.append(entry)
        elif isinstance(entry, dict) and "include-group" in entry:
            target = str(entry["include-group"])
            result.extend(_resolve_pep735_group(groups, target, seen=seen))
    return result


def _collect_poetry_dependencies(
    data: dict[str, Any],
    *,
    location: SourceLocation,
    records: list[DependencyRecord],
) -> None:
    tool = data.get("tool")
    if not isinstance(tool, dict):
        return
    poetry = tool.get("poetry")
    if not isinstance(poetry, dict):
        return

    main_deps = poetry.get("dependencies")
    if isinstance(main_deps, dict):
        _collect_poetry_table(main_deps, group="default", location=location, records=records)

    groups = poetry.get("group")
    if isinstance(groups, dict):
        for group_name, group_body in groups.items():
            if isinstance(group_body, dict) and isinstance(group_body.get("dependencies"), dict):
                _collect_poetry_table(
                    group_body["dependencies"],
                    group=str(group_name),
                    location=location,
                    records=records,
                )


def _collect_poetry_table(
    table: dict[str, Any],
    *,
    group: str,
    location: SourceLocation,
    records: list[DependencyRecord],
) -> None:
    for pkg_name, spec in table.items():
        if str(pkg_name).lower() == "python":
            continue
        constraint: str | None = None
        source_kind = DependencySourceKind.REGISTRY
        source_url: str | None = None
        is_optional = group != "default"

        if isinstance(spec, str):
            constraint = spec
        elif isinstance(spec, dict):
            constraint = str(spec["version"]) if "version" in spec else None
            is_optional = bool(spec.get("optional", is_optional))
            if "git" in spec:
                source_kind = DependencySourceKind.GIT
                source_url = str(spec["git"])
            elif "path" in spec:
                source_kind = DependencySourceKind.LOCAL_PATH
                source_url = str(spec["path"])
            elif "url" in spec:
                source_kind = DependencySourceKind.DIRECT_URL
                source_url = str(spec["url"])

        records.append(
            build_registry_or_fallback_record(
                raw_declaration=f"{pkg_name} = {spec!r}",
                raw_name=str(pkg_name),
                ecosystem=Ecosystem.PYPI,
                version_constraint=constraint,
                is_direct=True,
                dependency_group=group,
                source_kind=source_kind,
                source_url=source_url,
                is_optional=is_optional,
                location=location,
            )
        )
