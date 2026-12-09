"""OSV API vulnerability intelligence client and advisory normalizer."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from depveridian.config import DepveridianSettings
from depveridian.registries import BoundedRegistryHTTPClient
from depveridian.schemas import (
    DependencyRecord,
    Ecosystem,
    SeverityLevel,
    VulnerabilityAdvisory,
)

_ECOSYSTEM_OSV_MAP = {
    Ecosystem.PYPI: "PyPI",
    Ecosystem.NPM: "npm",
}

_SEVERITY_STRING_MAP = {
    "CRITICAL": SeverityLevel.CRITICAL,
    "HIGH": SeverityLevel.HIGH,
    "MODERATE": SeverityLevel.MEDIUM,
    "MEDIUM": SeverityLevel.MEDIUM,
    "LOW": SeverityLevel.LOW,
}


@dataclass(slots=True)
class OSVScanResult:
    """Structured outcome of scanning resolved dependencies against OSV."""

    advisories_by_package: dict[tuple[Ecosystem, str, str], list[VulnerabilityAdvisory]] = field(
        default_factory=dict
    )
    withdrawn_advisories: list[VulnerabilityAdvisory] = field(default_factory=list)
    incomplete_packages: list[DependencyRecord] = field(default_factory=list)
    operational_errors: list[str] = field(default_factory=list)


class OSVClient:
    """Async OSV API client using bounded HTTPX requests without fabricating scores."""

    def __init__(
        self,
        client: BoundedRegistryHTTPClient,
        settings: DepveridianSettings | None = None,
    ) -> None:
        self._client = client
        self._settings = settings or DepveridianSettings()

    async def scan_dependencies(self, records: list[DependencyRecord]) -> OSVScanResult:
        """Scan exact resolved dependency versions via OSV querybatch and vuln hydration."""
        scan_result = OSVScanResult()
        resolved_targets: list[tuple[Ecosystem, str, str]] = []
        seen_targets: set[tuple[Ecosystem, str, str]] = set()

        for rec in records:
            if not rec.is_public_registry_package:
                continue
            if not rec.resolved_version:
                scan_result.incomplete_packages.append(rec)
                continue
            key = (rec.ecosystem, rec.normalized_name, rec.resolved_version)
            if key not in seen_targets:
                seen_targets.add(key)
                resolved_targets.append(key)

        if not resolved_targets:
            return scan_result

        batch_url = f"{self._settings.osv_base_url}/v1/querybatch"
        queries = [
            {
                "package": {
                    "ecosystem": _ECOSYSTEM_OSV_MAP[eco],
                    "name": pkg_name,
                },
                "version": version,
            }
            for eco, pkg_name, version in resolved_targets
        ]

        batch_res = await self._client.post_json(batch_url, {"queries": queries})
        if batch_res.rate_limited or batch_res.unavailable or not isinstance(batch_res.data, dict):
            scan_result.operational_errors.append(
                batch_res.error_detail or "OSV batch query unavailable"
            )
            return scan_result

        results_list = batch_res.data.get("results")
        if not isinstance(results_list, list):
            scan_result.operational_errors.append("Malformed OSV querybatch response")
            return scan_result

        vuln_ids_to_fetch: set[str] = set()
        target_vuln_ids: dict[tuple[Ecosystem, str, str], list[str]] = {}

        for target, entry in zip(resolved_targets, results_list, strict=False):
            if not isinstance(entry, dict):
                continue
            vulns = entry.get("vulns")
            if not isinstance(vulns, list):
                continue
            ids = [str(v["id"]) for v in vulns if isinstance(v, dict) and v.get("id")]
            target_vuln_ids[target] = ids
            vuln_ids_to_fetch.update(ids)

        if not vuln_ids_to_fetch:
            return scan_result

        hydrated = await self._hydrate_vulnerabilities(sorted(vuln_ids_to_fetch), scan_result)

        for target, raw_ids in target_vuln_ids.items():
            eco, pkg_name, version = target
            raw_advisories: list[VulnerabilityAdvisory] = []
            for vuln_id in raw_ids:
                raw_doc = hydrated.get(vuln_id)
                if raw_doc is None:
                    continue
                adv = normalize_osv_advisory(
                    raw_doc,
                    ecosystem=eco,
                    package_name=pkg_name,
                    affected_version=version,
                )
                if adv.is_withdrawn:
                    scan_result.withdrawn_advisories.append(adv)
                    continue
                raw_advisories.append(adv)

            deduped = deduplicate_advisories(raw_advisories)
            if deduped:
                scan_result.advisories_by_package[target] = deduped

        return scan_result

    async def query_package(
        self,
        ecosystem: Ecosystem,
        package_name: str,
        version: str,
    ) -> tuple[list[VulnerabilityAdvisory], str | None]:
        """Query OSV directly for a single resolved package version."""
        url = f"{self._settings.osv_base_url}/v1/query"
        payload = {
            "package": {"ecosystem": _ECOSYSTEM_OSV_MAP[ecosystem], "name": package_name},
            "version": version,
        }
        res = await self._client.post_json(url, payload)
        if res.rate_limited or res.unavailable or not isinstance(res.data, dict):
            return [], res.error_detail or "OSV query failed"

        vulns = res.data.get("vulns")
        if not isinstance(vulns, list):
            return [], None

        active: list[VulnerabilityAdvisory] = []
        for raw_doc in vulns:
            if not isinstance(raw_doc, dict):
                continue
            adv = normalize_osv_advisory(
                raw_doc,
                ecosystem=ecosystem,
                package_name=package_name,
                affected_version=version,
            )
            if not adv.is_withdrawn:
                active.append(adv)

        return deduplicate_advisories(active), None

    async def _hydrate_vulnerabilities(
        self,
        vuln_ids: list[str],
        scan_result: OSVScanResult,
    ) -> dict[str, dict[str, Any]]:
        async def fetch_one(vid: str) -> tuple[str, dict[str, Any] | None, str | None]:
            url = f"{self._settings.osv_base_url}/v1/vulns/{vid}"
            res = await self._client.get_json(url)
            if res.rate_limited or res.unavailable or not isinstance(res.data, dict):
                return vid, None, res.error_detail or f"Failed fetching advisory {vid}"
            return vid, res.data, None

        tasks = [fetch_one(vid) for vid in vuln_ids]
        fetched = await asyncio.gather(*tasks)
        out: dict[str, dict[str, Any]] = {}
        for vid, doc, err in fetched:
            if err:
                scan_result.operational_errors.append(err)
            elif doc is not None:
                out[vid] = doc
        return out


def normalize_osv_advisory(
    doc: dict[str, Any],
    *,
    ecosystem: Ecosystem,
    package_name: str,
    affected_version: str | None,
) -> VulnerabilityAdvisory:
    """Convert raw OSV JSON into a VulnerabilityAdvisory without inventing scores."""
    osv_id = str(doc.get("id", "UNKNOWN"))
    aliases_raw = doc.get("aliases")
    aliases = _unique_str_list(aliases_raw)

    cvss_vectors: list[str] = []
    severity_entries = doc.get("severity")
    if isinstance(severity_entries, list):
        for entry in severity_entries:
            if isinstance(entry, dict) and isinstance(entry.get("score"), str):
                cvss_vectors.append(entry["score"].strip())

    db_specific = doc.get("database_specific")
    db_dict: dict[str, Any] = db_specific if isinstance(db_specific, dict) else {}
    severity_label = _extract_severity_label(db_dict, doc)

    fixed_versions = _extract_fixed_versions(doc.get("affected"))
    references = _extract_references(doc.get("references"))
    source_db = _infer_source_database(osv_id)

    return VulnerabilityAdvisory(
        osv_id=osv_id,
        aliases=aliases,
        ecosystem=ecosystem,
        package_name=package_name,
        affected_version=affected_version,
        summary=_as_optional_str(doc.get("summary")),
        details=_as_optional_str(doc.get("details")),
        severity_label=severity_label,
        cvss_vectors=cvss_vectors,
        cvss_score=None,
        published_at=_parse_iso(doc.get("published")),
        modified_at=_parse_iso(doc.get("modified")),
        withdrawn_at=_parse_iso(doc.get("withdrawn")),
        fixed_versions=fixed_versions,
        references=references,
        source_database=source_db,
    )


def deduplicate_advisories(advisories: list[VulnerabilityAdvisory]) -> list[VulnerabilityAdvisory]:
    """Merge duplicate advisories sharing OSV IDs or overlapping CVE/GHSA aliases."""
    merged: list[VulnerabilityAdvisory] = []
    seen_clusters: list[set[str]] = []

    for adv in advisories:
        keys = {adv.osv_id, *adv.aliases}
        matched_idx: int | None = None
        for idx, cluster in enumerate(seen_clusters):
            if cluster & keys:
                matched_idx = idx
                break

        if matched_idx is None:
            seen_clusters.append(set(keys))
            merged.append(adv)
            continue

        existing = merged[matched_idx]
        seen_clusters[matched_idx].update(keys)
        combined_aliases = sorted(
            (set(existing.aliases) | set(adv.aliases) | {adv.osv_id}) - {existing.osv_id}
        )
        combined_fixed = sorted(set(existing.fixed_versions) | set(adv.fixed_versions))
        combined_refs = sorted(set(existing.references) | set(adv.references))
        severity = (
            existing.severity_label
            if existing.severity_label is not SeverityLevel.UNKNOWN
            else adv.severity_label
        )
        merged[matched_idx] = existing.model_copy(
            update={
                "aliases": combined_aliases,
                "fixed_versions": combined_fixed,
                "references": combined_refs,
                "severity_label": severity,
                "summary": existing.summary or adv.summary,
            }
        )

    return merged


def _extract_severity_label(db_dict: dict[str, Any], doc: dict[str, Any]) -> SeverityLevel:
    raw_sev = db_dict.get("severity")
    if isinstance(raw_sev, str):
        mapped = _SEVERITY_STRING_MAP.get(raw_sev.strip().upper())
        if mapped is not None:
            return mapped

    affected = doc.get("affected")
    if isinstance(affected, list):
        for item in affected:
            if not isinstance(item, dict):
                continue
            eco_spec = item.get("ecosystem_specific")
            if isinstance(eco_spec, dict) and isinstance(eco_spec.get("severity"), str):
                mapped = _SEVERITY_STRING_MAP.get(eco_spec["severity"].strip().upper())
                if mapped is not None:
                    return mapped
    return SeverityLevel.UNKNOWN


def _extract_fixed_versions(affected: Any) -> list[str]:
    if not isinstance(affected, list):
        return []
    fixed: list[str] = []
    for item in affected:
        if not isinstance(item, dict):
            continue
        ranges = item.get("ranges")
        if not isinstance(ranges, list):
            continue
        for rng in ranges:
            if not isinstance(rng, dict):
                continue
            events = rng.get("events")
            if not isinstance(events, list):
                continue
            for ev in events:
                if isinstance(ev, dict) and isinstance(ev.get("fixed"), str):
                    val = ev["fixed"].strip()
                    if val and val not in fixed:
                        fixed.append(val)
    return fixed


def _extract_references(refs: Any) -> list[str]:
    if not isinstance(refs, list):
        return []
    urls: list[str] = []
    for ref in refs:
        if isinstance(ref, dict) and isinstance(ref.get("url"), str):
            val = ref["url"].strip()
            if val and val not in urls:
                urls.append(val)
    return urls


def _infer_source_database(osv_id: str) -> str:
    prefix = osv_id.split("-", 1)[0].upper()
    if prefix in {"GHSA", "PYSEC", "CVE", "RUSTSEC", "GO"}:
        return prefix
    return "OSV"


def _unique_str_list(raw: Any) -> list[str]:
    if not isinstance(raw, list):
        return []
    seen: list[str] = []
    for item in raw:
        if isinstance(item, str):
            val = item.strip()
            if val and val not in seen:
                seen.append(val)
    return seen


def _parse_iso(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _as_optional_str(raw: Any) -> str | None:
    if isinstance(raw, str):
        cleaned = raw.strip()
        return cleaned if cleaned else None
    return None
