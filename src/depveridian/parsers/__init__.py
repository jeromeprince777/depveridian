"""Dependency manifest and lockfile parsers for Python and JavaScript/TypeScript."""

from depveridian.parsers.discovery import (
    discover_manifests,
    is_supported_manifest_name,
    parse_manifest_file,
    parse_target,
)
from depveridian.parsers.npm_lock import parse_package_lock_file
from depveridian.parsers.package_json import parse_package_json_file
from depveridian.parsers.pyproject import parse_pyproject_file
from depveridian.parsers.requirements import parse_requirements_file
from depveridian.parsers.uv_lock import parse_uv_lock_file

__all__ = [
    "discover_manifests",
    "is_supported_manifest_name",
    "parse_manifest_file",
    "parse_package_json_file",
    "parse_package_lock_file",
    "parse_pyproject_file",
    "parse_requirements_file",
    "parse_target",
    "parse_uv_lock_file",
]
