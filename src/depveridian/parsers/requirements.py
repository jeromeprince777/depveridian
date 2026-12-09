"""Parser for Python requirements.txt and constraints files."""

from __future__ import annotations

import re
from pathlib import Path

from depveridian.parsers.common import (
    build_registry_or_fallback_record,
    classify_url_source,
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

_PUBLIC_PYPI_HOSTS = ("https://pypi.org", "https://pypi.python.org")
_HASH_OPT_RE = re.compile(r"\s+--hash=\S+")


def parse_requirements_file(
    path: Path,
    *,
    root: Path | None = None,
    dependency_group: str = "default",
    _visited: set[Path] | None = None,
) -> DependencyInventory:
    """Parse a requirements.txt file without executing pip or external commands."""
    effective_root = root or path.parent
    safe_path = ensure_within_root(path, effective_root)
    visited = _visited if _visited is not None else set()

    if safe_path in visited:
        return DependencyInventory(root_path=effective_root.as_posix())
    visited.add(safe_path)

    rel_file = relative_display_path(safe_path, effective_root)
    records: list[DependencyRecord] = []
    manifest_files: list[str] = [rel_file]
    unparsed: list[str] = []
    custom_registry: str | None = None

    raw_lines = safe_path.read_text(encoding="utf-8").splitlines()
    logical_lines = _join_continuations(raw_lines)

    for line_no, raw_line in logical_lines:
        cleaned = _strip_inline_comment(raw_line).strip()
        if not cleaned:
            continue

        # Strip --hash=... options before PEP 508 parsing
        cleaned_no_hash = _HASH_OPT_RE.sub("", cleaned).strip()
        location = SourceLocation(file_path=rel_file, line=line_no)

        if cleaned_no_hash.startswith(("-i ", "--index-url ", "--extra-index-url ")):
            _, url = cleaned_no_hash.split(None, 1)
            url = url.strip()
            if not url.startswith(_PUBLIC_PYPI_HOSTS):
                custom_registry = url
            continue

        if cleaned_no_hash.startswith(("-r ", "--requirement ", "-c ", "--constraint ")):
            _, ref = cleaned_no_hash.split(None, 1)
            ref_path = safe_path.parent / ref.strip()
            try:
                nested = parse_requirements_file(
                    ref_path,
                    root=effective_root,
                    dependency_group=dependency_group,
                    _visited=visited,
                )
            except (OSError, ValueError):
                unparsed.append(f"{rel_file}:{line_no}: {cleaned}")
                continue
            records.extend(nested.records)
            for mf in nested.manifest_files:
                if mf not in manifest_files:
                    manifest_files.append(mf)
            unparsed.extend(nested.unparsed_entries)
            continue

        if cleaned_no_hash.startswith(("-e ", "--editable ")):
            _, target = cleaned_no_hash.split(None, 1)
            target = target.strip()
            records.append(
                _non_registry_record(
                    raw_declaration=cleaned,
                    target=target,
                    source_kind=DependencySourceKind.EDITABLE,
                    dependency_group=dependency_group,
                    location=location,
                )
            )
            continue

        if cleaned_no_hash.startswith("-"):
            # Other pip CLI options (e.g., --no-binary, --find-links, --trusted-host)
            continue

        if _looks_like_url_or_path(cleaned_no_hash):
            records.append(
                _non_registry_record(
                    raw_declaration=cleaned,
                    target=cleaned_no_hash,
                    source_kind=classify_url_source(cleaned_no_hash),
                    dependency_group=dependency_group,
                    location=location,
                )
            )
            continue

        rec = parse_pep508_spec(
            cleaned_no_hash,
            dependency_group=dependency_group,
            is_direct=True,
            registry_source=custom_registry,
            location=location,
        )
        if rec is None:
            unparsed.append(f"{rel_file}:{line_no}: {cleaned}")
        else:
            records.append(rec)

    return DependencyInventory(
        root_path=effective_root.as_posix(),
        manifest_files=manifest_files,
        records=records,
        unparsed_entries=unparsed,
    )


def _join_continuations(lines: list[str]) -> list[tuple[int, str]]:
    result: list[tuple[int, str]] = []
    buffer = ""
    start_line = 1
    for idx, line in enumerate(lines, start=1):
        if not buffer:
            start_line = idx
        if line.rstrip().endswith("\\"):
            buffer += line.rstrip()[:-1] + " "
        else:
            buffer += line
            result.append((start_line, buffer))
            buffer = ""
    if buffer:
        result.append((start_line, buffer))
    return result


def _strip_inline_comment(line: str) -> str:
    # Only treat '#' preceded by whitespace or at start of line as comment
    # (preserves URL fragments such as git+https://...#egg=pkg).
    stripped = line.lstrip()
    if stripped.startswith("#"):
        return ""
    match = re.search(r"\s+#", line)
    if match:
        return line[: match.start()]
    return line


def _looks_like_url_or_path(spec: str) -> bool:
    if "@" in spec:
        return False
    lowered = spec.lower()
    return (
        lowered.startswith(("git+", "hg+", "svn+", "bzr+", "http://", "https://", "file:"))
        or lowered.startswith(("./", "../", "/", ".\\", "..\\"))
        or lowered.endswith((".whl", ".tar.gz", ".zip"))
    )


def _non_registry_record(
    *,
    raw_declaration: str,
    target: str,
    source_kind: DependencySourceKind,
    dependency_group: str,
    location: SourceLocation,
) -> DependencyRecord:
    egg_match = re.search(r"#egg=([A-Za-z0-9._-]+)", target)
    name = egg_match.group(1) if egg_match else Path(target.rstrip("/\\")).name or target
    return build_registry_or_fallback_record(
        raw_declaration=raw_declaration,
        raw_name=name,
        ecosystem=Ecosystem.PYPI,
        is_direct=True,
        dependency_group=dependency_group,
        source_kind=source_kind,
        source_url=target,
        location=location,
    )
