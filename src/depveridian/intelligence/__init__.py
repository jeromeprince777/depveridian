"""Security and license intelligence integrations."""

from depveridian.intelligence.osv import (
    OSVClient,
    OSVScanResult,
    deduplicate_advisories,
    normalize_osv_advisory,
)

__all__ = [
    "OSVClient",
    "OSVScanResult",
    "deduplicate_advisories",
    "normalize_osv_advisory",
]
