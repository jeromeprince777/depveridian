"""Package name normalization, validation, and PURL identity models."""

from __future__ import annotations

import re

from packageurl import PackageURL
from pydantic import BaseModel, Field

from depveridian.schemas.enums import Ecosystem

_PYPI_NAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$")
_PYPI_NORMALIZE_RE = re.compile(r"[-_.]+")

# npm naming rules: lowercase URL-safe characters, max length 214, optional @scope/pkg,
# no leading dots/underscores in scope or package name, and no path traversal segments.
_NPM_NAME_RE = re.compile(
    r"^(?:@[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?/)?[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$"
)
_NPM_SINGLE_CHAR_RE = re.compile(r"^(?:@[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?/)?[a-z0-9]$")
_NPM_MAX_LENGTH = 214


def is_valid_package_name(name: str, ecosystem: Ecosystem) -> bool:
    """Validate package name syntax according to ecosystem rules."""
    candidate = name.strip()
    if not candidate or "\\" in candidate or any(ch.isspace() for ch in candidate):
        return False

    if ecosystem is Ecosystem.PYPI:
        return bool(_PYPI_NAME_RE.match(candidate))

    if ".." in candidate or len(candidate) > _NPM_MAX_LENGTH:
        return False
    return bool(_NPM_NAME_RE.match(candidate) or _NPM_SINGLE_CHAR_RE.match(candidate))


def normalize_package_name(name: str, ecosystem: Ecosystem) -> str:
    """Normalize a package name using ecosystem-specific canonical rules."""
    candidate = name.strip()
    if not is_valid_package_name(candidate, ecosystem):
        raise ValueError(f"Invalid {ecosystem.value} package name: {name!r}")

    if ecosystem is Ecosystem.PYPI:
        return _PYPI_NORMALIZE_RE.sub("-", candidate).lower()

    return candidate


def split_npm_name(normalized_name: str) -> tuple[str | None, str]:
    """Split a normalized npm name into (scope_or_none, package_name)."""
    if normalized_name.startswith("@"):
        scope, pkg = normalized_name.split("/", 1)
        return scope, pkg
    return None, normalized_name


def build_purl(
    ecosystem: Ecosystem,
    normalized_name: str,
    version: str | None = None,
) -> str:
    """Construct a canonical Package URL (PURL) string."""
    if ecosystem is Ecosystem.NPM:
        namespace, name = split_npm_name(normalized_name)
        return PackageURL(
            type="npm",
            namespace=namespace,
            name=name,
            version=version,
        ).to_string()

    return PackageURL(
        type="pypi",
        name=normalized_name,
        version=version,
    ).to_string()


class PackageIdentity(BaseModel):
    """Canonical identity of a software package across ecosystems."""

    raw_name: str = Field(min_length=1)
    normalized_name: str = Field(min_length=1)
    ecosystem: Ecosystem
    namespace: str | None = None
    name: str = Field(min_length=1)
    purl: str = Field(min_length=1)

    @classmethod
    def from_name(
        cls,
        raw_name: str,
        ecosystem: Ecosystem,
        *,
        version: str | None = None,
    ) -> PackageIdentity:
        """Create a validated PackageIdentity from a raw package name."""
        normalized = normalize_package_name(raw_name, ecosystem)
        if ecosystem is Ecosystem.NPM:
            namespace, name = split_npm_name(normalized)
        else:
            namespace, name = None, normalized
        purl = build_purl(ecosystem, normalized, version=version)
        return cls(
            raw_name=raw_name.strip(),
            normalized_name=normalized,
            ecosystem=ecosystem,
            namespace=namespace,
            name=name,
            purl=purl,
        )
