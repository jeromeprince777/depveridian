"""CycloneDX 1.5 JSON SBOM emitter for verified dependency inventories."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from typing import Any

from depveridian import __version__
from depveridian.analysis import VerificationBundle
from depveridian.schemas import DependencyInventory, DependencyRecord, Ecosystem


def render_cyclonedx_sbom(
    inventory: DependencyInventory,
    *,
    bundle: VerificationBundle | None = None,
    serial_number: str | None = None,
) -> str:
    """Emit a CycloneDX 1.5 JSON SBOM from parsed and verified dependencies."""
    components: list[dict[str, Any]] = []
    seen_keys: set[tuple[Ecosystem, str, str | None]] = set()

    for rec in inventory.records:
        key = (rec.ecosystem, rec.normalized_name, rec.resolved_version)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        components.append(_build_component(rec, bundle=bundle))

    bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": serial_number or f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(tz=UTC).isoformat(),
            "tools": [
                {
                    "vendor": "Depveridian",
                    "name": "depveridian",
                    "version": __version__,
                }
            ],
        },
        "components": components,
    }
    return json.dumps(bom, indent=2)


def _build_component(
    rec: DependencyRecord,
    *,
    bundle: VerificationBundle | None,
) -> dict[str, Any]:
    comp: dict[str, Any] = {
        "type": "library",
        "name": rec.normalized_name,
        "scope": "optional" if rec.is_optional else "required",
        "properties": [
            {"name": "depveridian:ecosystem", "value": rec.ecosystem.value},
            {"name": "depveridian:source_kind", "value": rec.source_kind.value},
            {"name": "depveridian:direct", "value": str(rec.is_direct).lower()},
        ],
    }
    version_val = rec.resolved_version or rec.version_constraint
    if version_val:
        comp["version"] = version_val
    if rec.purl:
        comp["purl"] = rec.purl

    if bundle is not None:
        meta = bundle.metadata_by_key.get(
            (rec.ecosystem, rec.normalized_name, rec.resolved_version)
        )
        if meta is not None and meta.license_expression:
            comp["licenses"] = [{"expression": meta.license_expression}]

    return comp
