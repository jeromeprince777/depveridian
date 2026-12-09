"""npm Registry API adapter with scoped package support and deprecation detection."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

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


class NpmRegistryAdapter(RegistryAdapter):
    """Verify JavaScript/TypeScript packages against the official npm Registry API."""

    ecosystem = Ecosystem.NPM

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
        """Fetch npm registry metadata for unscoped or @scope/name packages."""
        raw_name = name.strip()
        if not is_valid_package_name(raw_name, Ecosystem.NPM):
            return RegistryMetadata(
                package_name=raw_name or name,
                normalized_name=raw_name or "invalid",
                ecosystem=Ecosystem.NPM,
                requested_version=version,
                status=VerificationStatus.INVALID_PACKAGE_NAME,
                registry_source=self._settings.npm_base_url,
                error_detail=f"Invalid npm package name syntax: {name!r}",
            )

        normalized = normalize_package_name(raw_name, Ecosystem.NPM)
        encoded = quote(normalized, safe="@")
        endpoint = f"{self._settings.npm_base_url}/{encoded}"
        result = await self._client.get_json(endpoint)

        if result.rate_limited:
            return RegistryMetadata(
                package_name=raw_name,
                normalized_name=normalized,
                ecosystem=Ecosystem.NPM,
                requested_version=version,
                status=VerificationStatus.RATE_LIMITED,
                registry_source=endpoint,
                error_detail=result.error_detail,
            )

        if result.unavailable:
            return RegistryMetadata(
                package_name=raw_name,
                normalized_name=normalized,
                ecosystem=Ecosystem.NPM,
                requested_version=version,
                status=VerificationStatus.REGISTRY_UNAVAILABLE,
                registry_source=endpoint,
                error_detail=result.error_detail,
            )

        if result.status_code == 404 or not isinstance(result.data, dict):
            return RegistryMetadata(
                package_name=raw_name,
                normalized_name=normalized,
                ecosystem=Ecosystem.NPM,
                requested_version=version,
                status=VerificationStatus.NOT_FOUND,
                registry_source=endpoint,
            )

        return _parse_npm_payload(
            payload=result.data,
            raw_name=raw_name,
            normalized=normalized,
            requested_version=version,
            endpoint=endpoint,
        )


def _parse_npm_payload(
    *,
    payload: dict[str, Any],
    raw_name: str,
    normalized: str,
    requested_version: str | None,
    endpoint: str,
) -> RegistryMetadata:
    versions_raw = payload.get("versions")
    versions_dict: dict[str, Any] = versions_raw if isinstance(versions_raw, dict) else {}
    dist_tags_raw = payload.get("dist-tags")
    dist_tags: dict[str, Any] = dist_tags_raw if isinstance(dist_tags_raw, dict) else {}

    time_raw = payload.get("time")
    time_dict: dict[str, Any] = time_raw if isinstance(time_raw, dict) else {}

    # Unpublished npm packages can return a stub document with time.unpublished and no versions.
    if not versions_dict and "unpublished" in time_dict:
        return RegistryMetadata(
            package_name=raw_name,
            normalized_name=normalized,
            ecosystem=Ecosystem.NPM,
            requested_version=requested_version,
            status=VerificationStatus.NOT_FOUND,
            registry_source=endpoint,
            error_detail="Package was unpublished from npm",
        )

    available_versions = [str(k) for k in versions_dict]
    latest_version = _as_optional_str(dist_tags.get("latest"))
    release_timestamps = _extract_npm_timestamps(time_dict, set(available_versions))

    target_version = requested_version or latest_version
    status = VerificationStatus.EXISTS
    if requested_version is not None and requested_version not in versions_dict:
        status = VerificationStatus.VERSION_NOT_FOUND

    version_doc: dict[str, Any] = {}
    if target_version and isinstance(versions_dict.get(target_version), dict):
        version_doc = versions_dict[target_version]
    elif latest_version and isinstance(versions_dict.get(latest_version), dict):
        version_doc = versions_dict[latest_version]

    deprecation_msg = _as_optional_str(version_doc.get("deprecated")) or _as_optional_str(
        payload.get("deprecated")
    )
    is_deprecated = deprecation_msg is not None

    license_raw = _extract_npm_license(version_doc.get("license") or payload.get("license"))
    repository_url = _extract_npm_repository(
        version_doc.get("repository") or payload.get("repository")
    )
    maintainers = _extract_npm_maintainers(
        version_doc.get("maintainers") or payload.get("maintainers")
    )
    description = _as_optional_str(version_doc.get("description")) or _as_optional_str(
        payload.get("description")
    )

    dist_info = version_doc.get("dist")
    dist_dict: dict[str, Any] = dist_info if isinstance(dist_info, dict) else {}

    return RegistryMetadata(
        package_name=_as_optional_str(payload.get("name")) or raw_name,
        normalized_name=normalized,
        ecosystem=Ecosystem.NPM,
        requested_version=requested_version,
        status=status,
        available_versions=available_versions,
        latest_version=latest_version,
        release_timestamps=release_timestamps,
        description=description,
        license_expression=license_raw,
        license_raw=license_raw,
        repository_url=repository_url,
        maintainers=maintainers,
        is_deprecated=is_deprecated,
        deprecation_message=deprecation_msg,
        distribution_metadata={
            "dist_tags": {str(k): str(v) for k, v in dist_tags.items()},
            "integrity": _as_optional_str(dist_dict.get("integrity")),
            "shasum": _as_optional_str(dist_dict.get("shasum")),
        },
        registry_source=endpoint,
    )


def _extract_npm_timestamps(
    time_dict: dict[str, Any],
    known_versions: set[str],
) -> dict[str, datetime]:
    timestamps: dict[str, datetime] = {}
    for key, val in time_dict.items():
        if key not in known_versions or not isinstance(val, str):
            continue
        dt = _parse_iso_datetime(val)
        if dt is not None:
            timestamps[key] = dt
    return timestamps


def _parse_iso_datetime(raw: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _extract_npm_license(raw: Any) -> str | None:
    if isinstance(raw, str):
        return _as_optional_str(raw)
    if isinstance(raw, dict):
        return _as_optional_str(raw.get("type"))
    if isinstance(raw, list):
        items = [_extract_npm_license(item) for item in raw]
        clean = [item for item in items if item]
        return " OR ".join(clean) if clean else None
    return None


def _extract_npm_repository(raw: Any) -> str | None:
    url: str | None = None
    if isinstance(raw, str):
        url = _as_optional_str(raw)
    elif isinstance(raw, dict):
        url = _as_optional_str(raw.get("url"))
    if not url:
        return None
    if url.startswith("git+"):
        url = url[4:]
    if url.endswith(".git"):
        url = url[:-4]
    return url


def _extract_npm_maintainers(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    names: list[str] = []
    for entry in raw:
        if isinstance(entry, dict):
            name = _as_optional_str(entry.get("name"))
            if name and name not in names:
                names.append(name)
        elif isinstance(entry, str):
            name = _as_optional_str(entry)
            if name and name not in names:
                names.append(name)
    return names


def _as_optional_str(value: Any) -> str | None:
    if isinstance(value, str):
        cleaned = value.strip()
        return cleaned if cleaned else None
    return None
