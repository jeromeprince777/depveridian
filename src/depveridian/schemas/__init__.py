"""Versioned Pydantic schemas for Depveridian."""

from depveridian.schemas.dependency import (
    DependencyInventory,
    DependencyRecord,
    SourceLocation,
)
from depveridian.schemas.enums import (
    SCHEMA_VERSION,
    ConfidenceLevel,
    DependencySourceKind,
    Ecosystem,
    ExitCode,
    FindingCategory,
    PolicyOutcome,
    SeverityLevel,
    SignalClassification,
    VerificationStatus,
)
from depveridian.schemas.findings import (
    EvidenceSource,
    ScanReport,
    ScanSummary,
    SecurityFinding,
    make_finding_id,
)
from depveridian.schemas.identity import (
    PackageIdentity,
    build_purl,
    is_valid_package_name,
    normalize_package_name,
    split_npm_name,
)
from depveridian.schemas.registry import (
    RegistryMetadata,
    SimilarityMatch,
    VulnerabilityAdvisory,
)

__all__ = [
    "SCHEMA_VERSION",
    "ConfidenceLevel",
    "DependencyInventory",
    "DependencyRecord",
    "DependencySourceKind",
    "Ecosystem",
    "EvidenceSource",
    "ExitCode",
    "FindingCategory",
    "PackageIdentity",
    "PolicyOutcome",
    "RegistryMetadata",
    "ScanReport",
    "ScanSummary",
    "SecurityFinding",
    "SeverityLevel",
    "SignalClassification",
    "SimilarityMatch",
    "SourceLocation",
    "VerificationStatus",
    "VulnerabilityAdvisory",
    "build_purl",
    "is_valid_package_name",
    "make_finding_id",
    "normalize_package_name",
    "split_npm_name",
]
