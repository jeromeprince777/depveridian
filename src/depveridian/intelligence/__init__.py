"""Security and license intelligence integrations."""

from depveridian.intelligence.licenses import (
    LICENSE_DISCLAIMER,
    LicenseAssessment,
    build_license_finding,
    evaluate_license_compliance,
    normalize_license_metadata,
)
from depveridian.intelligence.osv import (
    OSVClient,
    OSVScanResult,
    deduplicate_advisories,
    normalize_osv_advisory,
)

__all__ = [
    "LICENSE_DISCLAIMER",
    "LicenseAssessment",
    "OSVClient",
    "OSVScanResult",
    "build_license_finding",
    "deduplicate_advisories",
    "evaluate_license_compliance",
    "normalize_license_metadata",
    "normalize_osv_advisory",
]
