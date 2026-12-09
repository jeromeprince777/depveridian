"""PyPI JSON API registry adapter with PEP 503 normalization and PEP 440 version checks."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from packaging.version import InvalidVersion, Version

from depveridian.config import DepveridianSettings
from depveridian.registries.base import RegistryAdapter
from depveridian.registries.http import BoundedRegistryHTTPClient
from depveridian.schemas import (
    Ecosystem,
    RegistryMetadata,
    VerificationStatus,
    is_valid_package_name,
    normalize_package_name,
)

_PREFERRED_URL_KEYS = ("Source", "Source Code", "Repository", "GitHub", "Homepage", "Code")


class PyPIRegistryAdapter(RegistryAdapter):
    """Verify Python packages against the official PyPI JSON API."""

    ecosystem = Ecosystem.PYPI

    def __init__(
        self,
        client: BoundedRegistryHTTPClient,
        settings: DepveridianSettings | None = None,
    ) -> None:
        self._client = client
        self._settings = settings or DepveridianSettings()

    async def verify_package(
        self,
        name: str,
        version: str | None = None,
    ) -> RegistryMetadata:
        """Fetch PyPI metadata and classify existence, version availability, or failures."""
        raw_name = name.strip()
        if not is_valid_package_name(raw_name, Ecosystem.PYPI):
            return RegistryMetadata(
                package_name=raw_name or name,
                normalized_name=raw_name.lower() or "invalid",
                ecosystem=Ecosystem.PYPI,
                requested_version=version,
                status=VerificationStatus.INVALID_PACKAGE_NAME,
                registry_source=self._settings.pypi_base_url,
                error_detail=f"Invalid Python package name syntax: {name!r}",
            )

        normalized = normalize_package_name(raw_name, Ecosystem.PYPI)
        endpoint = f"{self._settings.pypi_base_url}/pypi/{normalized}/json"
        result = await self._client.get_json(endpoint)

        if result.rate_limited:
            return RegistryMetadata(
                package_name=raw_name,
                normalized_name=normalized,
                ecosystem=Ecosystem.PYPI,
                requested_version=version,
                status=VerificationStatus.RATE_LIMITED,
                registry_source=endpoint,
                error_detail=result.error_detail,
            )

        if result.unavailable:
            return RegistryMetadata(
                package_name=raw_name,
                normalized_name=normalized,
                ecosystem=Ecosystem.PYPI,
                requested_version=version,
                status=VerificationStatus.REGISTRY_UNAVAILABLE,
                registry_source=endpoint,
                error_detail=result.error_detail,
            )

        if result.status_code == 404 or not isinstance(result.data, dict):
            return RegistryMetadata(
                package_name=raw_name,
                normalized_name=normalized,
                ecosystem=Ecosystem.PYPI,
                requested_version=version,
                status=VerificationStatus.NOT_FOUND,
                registry_source=endpoint,
            )

        return _parse_pypi_payload(
            payload=result.data,
            raw_name=raw_name,
            normalized=normalized,
            requested_version=version,
            endpoint=endpoint,
        )


def _parse_pypi_payload(
    *,
    payload: dict[str, Any],
    raw_name: str,
    normalized: str,
    requested_version: str | None,
    endpoint: str,
) -> RegistryMetadata:
    info = payload.get("info")
    info_dict: dict[str, Any] = info if isinstance(info, dict) else {}
    releases = payload.get("releases")
    releases_dict: dict[str, Any] = releases if isinstance(releases, dict) else {}

    available_versions = [str(k) for k in releases_dict]
    release_timestamps = _extract_release_timestamps(releases_dict)
    latest_version = _as_optional_str(info_dict.get("version"))
    description = _as_optional_str(info_dict.get("summary"))

    license_expr = _as_optional_str(info_dict.get("license_expression"))
    license_raw = _as_optional_str(info_dict.get("license"))
    if not license_raw and isinstance(info_dict.get("classifiers"), list):
        license_classifiers = [
            str(c) for c in info_dict["classifiers"] if str(c).startswith("License ::")
        ]
        if license_classifiers:
            license_raw = "; ".join(license_classifiers)

    classifiers = (
        [str(c) for c in info_dict["classifiers"]]
        if isinstance(info_dict.get("classifiers"), list)
        else []
    )
    is_deprecated = any("Development Status :: 7 - Inactive" in c for c in classifiers)

    maintainers = _extract_maintainers(info_dict)
    repository_url = _extract_repository_url(info_dict)

    status = VerificationStatus.EXISTS
    is_yanked = False
    yank_reason: str | None = None

    if requested_version is not None:
        matched_key = _match_pypi_version(requested_version, releases_dict)
        if matched_key is None:
            status = VerificationStatus.VERSION_NOT_FOUND
        else:
            files = releases_dict.get(matched_key)
            if isinstance(files, list) and files:
                yanked_files = [f for f in files if isinstance(f, dict) and f.get("yanked")]
                if len(yanked_files) == len(files):
                    is_yanked = True
                    reasons = [
                        str(f["yanked_reason"]) for f in yanked_files if f.get("yanked_reason")
                    ]
                    yank_reason = reasons[0] if reasons else "Release marked yanked on PyPI"
    elif latest_version and latest_version in releases_dict:
        files = releases_dict.get(latest_version)
        if isinstance(files, list) and files:
            yanked_files = [f for f in files if isinstance(f, dict) and f.get("yanked")]
            if len(yanked_files) == len(files):
                is_yanked = True
                reasons = [str(f["yanked_reason"]) for f in yanked_files if f.get("yanked_reason")]
                yank_reason = reasons[0] if reasons else "Latest release marked yanked on PyPI"

    return RegistryMetadata(
        package_name=_as_optional_str(info_dict.get("name")) or raw_name,
        normalized_name=normalized,
        ecosystem=Ecosystem.PYPI,
        requested_version=requested_version,
        status=status,
        available_versions=available_versions,
        latest_version=latest_version,
        release_timestamps=release_timestamps,
        description=description,
        license_expression=license_expr,
        license_raw=license_raw,
        repository_url=repository_url,
        maintainers=maintainers,
        is_deprecated=is_deprecated,
        deprecation_message="Classified as Development Status :: 7 - Inactive"
        if is_deprecated
        else None,
        is_yanked=is_yanked,
        yank_reason=yank_reason,
        distribution_metadata={
            "requires_python": _as_optional_str(info_dict.get("requires_python")),
            "release_count": len(available_versions),
        },
        registry_source=endpoint,
    )


def _match_pypi_version(requested: str, releases: dict[str, Any]) -> str | None:
    if requested in releases:
        return requested
    try:
        target = Version(requested)
    except InvalidVersion:
        return None
    for candidate in releases:
        try:
            if Version(candidate) == target:
                return candidate
        except InvalidVersion:
            continue
    return None


def _extract_release_timestamps(releases: dict[str, Any]) -> dict[str, datetime]:
    timestamps: dict[str, datetime] = {}
    for ver, files in releases.items():
        if not isinstance(files, list) or not files:
            continue
        parsed_dates: list[datetime] = []
        for file_info in files:
            if not isinstance(file_info, dict):
                continue
            raw_ts = file_info.get("upload_time_iso_8601")
            if isinstance(raw_ts, str):
                dt = _parse_iso_datetime(raw_ts)
                if dt is not None:
                    parsed_dates.append(dt)
        if parsed_dates:
            timestamps[str(ver)] = min(parsed_dates)
    return timestamps


def _parse_iso_datetime(raw: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _extract_maintainers(info: dict[str, Any]) -> list[str]:
    found: list[str] = []
    for key in ("author", "maintainer"):
        val = _as_optional_str(info.get(key))
        if val and val not in found:
            found.append(val)
    return found


def _extract_repository_url(info: dict[str, Any]) -> str | None:
    project_urls = info.get("project_urls")
    if isinstance(project_urls, dict):
        lowered = {str(k).lower(): _as_optional_str(v) for k, v in project_urls.items()}
        for key in _PREFERRED_URL_KEYS:
            url = lowered.get(key.lower())
            if url:
                return url
        for val in lowered.values():
            if val:
                return val
    return _as_optional_str(info.get("home_page"))


def _as_optional_str(value: Any) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned if cleaned else None
    return None
