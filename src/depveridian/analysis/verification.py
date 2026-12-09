"""End-to-end dependency verification engine combining registries, cache, OSV, and heuristics."""

from __future__ import annotations

import asyncio
import fnmatch
from dataclasses import dataclass, field
from pathlib import Path

from depveridian.analysis.imports import analyze_python_imports, extract_install_commands
from depveridian.analysis.risk import RiskAssessor
from depveridian.analysis.similarity import SimilarityEngine
from depveridian.cache import SQLiteCache
from depveridian.config import DepveridianSettings
from depveridian.intelligence import OSVClient
from depveridian.parsers import parse_target
from depveridian.parsers.common import build_registry_or_fallback_record
from depveridian.registries import (
    BoundedRegistryHTTPClient,
    NpmRegistryAdapter,
    PyPIRegistryAdapter,
)
from depveridian.schemas import (
    DependencyInventory,
    DependencyRecord,
    Ecosystem,
    RegistryMetadata,
    SecurityFinding,
    SimilarityMatch,
    SourceLocation,
    VerificationStatus,
    VulnerabilityAdvisory,
    is_valid_package_name,
    normalize_package_name,
)


@dataclass(slots=True)
class VerificationBundle:
    """Complete verification artifacts for an inventory or package target."""

    inventory: DependencyInventory
    metadata_by_key: dict[tuple[Ecosystem, str, str | None], RegistryMetadata] = field(
        default_factory=dict
    )
    advisories_by_key: dict[tuple[Ecosystem, str, str], list[VulnerabilityAdvisory]] = field(
        default_factory=dict
    )
    similarity_by_key: dict[tuple[Ecosystem, str], list[SimilarityMatch]] = field(
        default_factory=dict
    )
    findings: list[SecurityFinding] = field(default_factory=list)
    operational_errors: list[str] = field(default_factory=list)


class VerificationEngine:
    """Verify dependencies before installation without executing untrusted repository code."""

    def __init__(
        self,
        *,
        settings: DepveridianSettings | None = None,
        http_client: BoundedRegistryHTTPClient | None = None,
        cache: SQLiteCache | None = None,
        similarity_engine: SimilarityEngine | None = None,
        risk_assessor: RiskAssessor | None = None,
        private_patterns: list[str] | None = None,
        scan_vulnerabilities: bool = True,
        check_similarity: bool = True,
    ) -> None:
        self._settings = settings or DepveridianSettings()
        self._external_client = http_client
        self._cache = cache or SQLiteCache(
            self._settings.cache_dir, default_ttl_seconds=self._settings.cache_ttl_seconds
        )
        self._similarity = similarity_engine or SimilarityEngine()
        self._risk = risk_assessor or RiskAssessor()
        self._private_patterns = private_patterns or []
        self._scan_vulnerabilities = scan_vulnerabilities
        self._check_similarity = check_similarity

    async def verify_package(
        self,
        package_name: str,
        ecosystem: Ecosystem,
        *,
        version: str | None = None,
    ) -> VerificationBundle:
        """Verify a single package name and optional version."""
        record = build_registry_or_fallback_record(
            raw_declaration=f"{package_name}=={version}" if version else package_name,
            raw_name=package_name,
            ecosystem=ecosystem,
            version_constraint=f"=={version}" if version else None,
            resolved_version=version,
        )
        inventory = DependencyInventory(records=[record])
        return await self.verify_inventory(inventory)

    async def verify_target(self, target: Path) -> VerificationBundle:
        """Discover and verify manifests in a file or directory target."""
        inventory = parse_target(target)
        return await self.verify_inventory(inventory)

    async def verify_install_commands(self, text: str) -> VerificationBundle:
        """Extract package specs from install command text and verify them."""
        records = extract_install_commands(text)
        inventory = DependencyInventory(records=records)
        return await self.verify_inventory(inventory)

    def inspect_python_imports(
        self,
        target: Path,
        *,
        inventory: DependencyInventory | None = None,
    ) -> list[DependencyRecord]:
        """Inspect Python AST imports and return unverified third-party candidate records."""
        declared = {r.normalized_name for r in inventory.records} if inventory else set()
        analysis = analyze_python_imports(target, known_distributions=declared)
        records: list[DependencyRecord] = []
        for cand in analysis.candidates:
            if cand.distribution_name in declared:
                continue
            records.append(
                build_registry_or_fallback_record(
                    raw_declaration=f"import {cand.import_name}",
                    raw_name=cand.distribution_name,
                    ecosystem=Ecosystem.PYPI,
                    is_direct=True,
                    location=SourceLocation(file_path=cand.file_path, line=cand.line),
                )
            )
        return records

    async def verify_inventory(self, inventory: DependencyInventory) -> VerificationBundle:
        """Verify all records in a DependencyInventory against registries, OSV, and similarity."""
        bundle = VerificationBundle(inventory=inventory)
        if not inventory.records:
            return bundle

        owns_client = self._external_client is None
        client = (
            self._external_client
            if self._external_client is not None
            else BoundedRegistryHTTPClient(self._settings)
        )
        try:
            pypi = PyPIRegistryAdapter(client, self._settings)
            npm = NpmRegistryAdapter(client, self._settings)
            osv = OSVClient(client, self._settings)

            public_records = [r for r in inventory.records if r.is_public_registry_package]
            await self._verify_registries(public_records, pypi=pypi, npm=npm, bundle=bundle)

            if self._scan_vulnerabilities:
                await self._scan_osv(public_records, osv=osv, bundle=bundle)

            if self._check_similarity:
                for rec in public_records:
                    sim_key = (rec.ecosystem, rec.normalized_name)
                    if sim_key not in bundle.similarity_by_key:
                        bundle.similarity_by_key[sim_key] = self._similarity.inspect(
                            rec.raw_name, rec.ecosystem
                        )

            for rec in inventory.records:
                target_ver = rec.resolved_version
                meta = bundle.metadata_by_key.get((rec.ecosystem, rec.normalized_name, target_ver))
                advs = (
                    bundle.advisories_by_key.get(
                        (rec.ecosystem, rec.normalized_name, target_ver), []
                    )
                    if target_ver
                    else []
                )
                sims = bundle.similarity_by_key.get((rec.ecosystem, rec.normalized_name), [])
                bundle.findings.extend(
                    self._risk.assess_package(
                        rec,
                        metadata=meta,
                        advisories=advs,
                        similarity_matches=sims,
                    )
                )
        finally:
            if owns_client:
                await client.aclose()

        return bundle

    async def _verify_registries(
        self,
        records: list[DependencyRecord],
        *,
        pypi: PyPIRegistryAdapter,
        npm: NpmRegistryAdapter,
        bundle: VerificationBundle,
    ) -> None:
        unique_keys: list[tuple[Ecosystem, str, str | None, str]] = []
        seen: set[tuple[Ecosystem, str, str | None]] = set()
        for rec in records:
            key = (rec.ecosystem, rec.normalized_name, rec.resolved_version)
            if key not in seen:
                seen.add(key)
                unique_keys.append(
                    (rec.ecosystem, rec.normalized_name, rec.resolved_version, rec.raw_name)
                )

        async def check_one(
            eco: Ecosystem,
            norm_name: str,
            version: str | None,
            raw_name: str,
        ) -> tuple[tuple[Ecosystem, str, str | None], RegistryMetadata]:
            key = (eco, norm_name, version)
            if self._matches_private_pattern(raw_name) or self._matches_private_pattern(norm_name):
                return key, RegistryMetadata(
                    package_name=raw_name,
                    normalized_name=norm_name,
                    ecosystem=eco,
                    requested_version=version,
                    status=VerificationStatus.PRIVATE_OR_UNVERIFIED,
                    registry_source="private-pattern-policy",
                )

            if not is_valid_package_name(raw_name, eco):
                return key, RegistryMetadata(
                    package_name=raw_name,
                    normalized_name=norm_name,
                    ecosystem=eco,
                    requested_version=version,
                    status=VerificationStatus.INVALID_PACKAGE_NAME,
                    registry_source="local-validator",
                    error_detail=f"Invalid {eco.value} package name: {raw_name!r}",
                )

            cached = self._cache.get_registry_metadata(
                eco,
                normalize_package_name(raw_name, eco),
                version,
                allow_stale=self._settings.offline,
            )
            if cached is not None:
                return key, cached

            if self._settings.offline:
                return key, RegistryMetadata(
                    package_name=raw_name,
                    normalized_name=norm_name,
                    ecosystem=eco,
                    requested_version=version,
                    status=VerificationStatus.REGISTRY_UNAVAILABLE,
                    registry_source="offline-cache",
                    error_detail=(
                        "Package metadata not available in local cache during offline mode"
                    ),
                )

            adapter = pypi if eco is Ecosystem.PYPI else npm
            meta = await adapter.verify_package(raw_name, version=version)
            if meta.status in {
                VerificationStatus.EXISTS,
                VerificationStatus.NOT_FOUND,
                VerificationStatus.VERSION_NOT_FOUND,
            }:
                self._cache.put_registry_metadata(meta)
            return key, meta

        results = await asyncio.gather(
            *(check_one(eco, norm, ver, raw) for eco, norm, ver, raw in unique_keys)
        )
        for key, meta in results:
            bundle.metadata_by_key[key] = meta
            if meta.status in {
                VerificationStatus.REGISTRY_UNAVAILABLE,
                VerificationStatus.RATE_LIMITED,
            }:
                bundle.operational_errors.append(
                    meta.error_detail or f"{meta.status.value} for {meta.package_name}"
                )

    async def _scan_osv(
        self,
        records: list[DependencyRecord],
        *,
        osv: OSVClient,
        bundle: VerificationBundle,
    ) -> None:
        # Exclude private-pattern packages from public OSV lookup to protect private names.
        eligible: list[DependencyRecord] = []
        for rec in records:
            if self._matches_private_pattern(rec.raw_name) or self._matches_private_pattern(
                rec.normalized_name
            ):
                continue
            if not rec.resolved_version:
                continue
            meta = bundle.metadata_by_key.get(
                (rec.ecosystem, rec.normalized_name, rec.resolved_version)
            )
            if meta and meta.status in {
                VerificationStatus.NOT_FOUND,
                VerificationStatus.INVALID_PACKAGE_NAME,
            }:
                continue
            cached = self._cache.get_advisories(
                rec.ecosystem,
                rec.normalized_name,
                rec.resolved_version,
                allow_stale=self._settings.offline,
            )
            if cached is not None:
                advs, _is_stale = cached
                if advs:
                    bundle.advisories_by_key[
                        (rec.ecosystem, rec.normalized_name, rec.resolved_version)
                    ] = advs
                continue
            if not self._settings.offline:
                eligible.append(rec)

        if not eligible:
            return

        osv_scan = await osv.scan_dependencies(eligible)
        bundle.operational_errors.extend(osv_scan.operational_errors)
        for key, advs in osv_scan.advisories_by_package.items():
            bundle.advisories_by_key[key] = advs
            self._cache.put_advisories(key[0], key[1], key[2], advs)
        if not osv_scan.operational_errors:
            for rec in eligible:
                if rec.resolved_version is None:
                    continue
                key = (rec.ecosystem, rec.normalized_name, rec.resolved_version)
                if key not in osv_scan.advisories_by_package:
                    self._cache.put_advisories(key[0], key[1], key[2], [])

    def _matches_private_pattern(self, name: str) -> bool:
        return any(fnmatch.fnmatch(name.lower(), pat.lower()) for pat in self._private_patterns)
