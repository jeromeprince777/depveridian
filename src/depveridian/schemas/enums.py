"""Enumerations and exit codes shared across Depveridian subsystems."""

from __future__ import annotations

from enum import IntEnum, StrEnum

SCHEMA_VERSION = "1.0"


class Ecosystem(StrEnum):
    """Supported package ecosystems."""

    PYPI = "pypi"
    NPM = "npm"


class VerificationStatus(StrEnum):
    """Explicit registry verification outcomes."""

    EXISTS = "EXISTS"
    NOT_FOUND = "NOT_FOUND"
    VERSION_NOT_FOUND = "VERSION_NOT_FOUND"
    PRIVATE_OR_UNVERIFIED = "PRIVATE_OR_UNVERIFIED"
    REGISTRY_UNAVAILABLE = "REGISTRY_UNAVAILABLE"
    RATE_LIMITED = "RATE_LIMITED"
    INVALID_PACKAGE_NAME = "INVALID_PACKAGE_NAME"
    UNSUPPORTED_SOURCE = "UNSUPPORTED_SOURCE"


class DependencySourceKind(StrEnum):
    """Origin classification for parsed dependency declarations."""

    REGISTRY = "registry"
    GIT = "git"
    LOCAL_PATH = "local_path"
    WORKSPACE = "workspace"
    DIRECT_URL = "direct_url"
    EDITABLE = "editable"
    PRIVATE_REGISTRY = "private_registry"


class SeverityLevel(StrEnum):
    """Standard finding severity levels."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"
    UNKNOWN = "UNKNOWN"


class FindingCategory(StrEnum):
    """Domain categories for security and policy findings."""

    MISSING_PACKAGE = "missing_package"
    MISSING_VERSION = "missing_version"
    INVALID_PACKAGE = "invalid_package"
    PRIVATE_OR_UNVERIFIED = "private_or_unverified"
    UNSUPPORTED_SOURCE = "unsupported_source"
    VULNERABILITY = "vulnerability"
    TYPOSQUATTING = "typosquatting"
    YANKED_RELEASE = "yanked_release"
    DEPRECATED_PACKAGE = "deprecated_package"
    RISKY_METADATA = "risky_metadata"
    LICENSE_POLICY = "license_policy"
    DEPENDENCY_CHANGE = "dependency_change"
    LOCKFILE_DRIFT = "lockfile_drift"
    POLICY_VIOLATION = "policy_violation"
    INCOMPLETE_COVERAGE = "incomplete_coverage"
    OPERATIONAL_FAILURE = "operational_failure"


class SignalClassification(StrEnum):
    """Distinguishes confirmed facts, policy failures, heuristics, gaps, and errors."""

    CONFIRMED_SECURITY_FINDING = "confirmed_security_finding"
    POLICY_VIOLATION = "policy_violation"
    HEURISTIC_WARNING = "heuristic_warning"
    MISSING_INFORMATION = "missing_information"
    OPERATIONAL_FAILURE = "operational_failure"


class ConfidenceLevel(StrEnum):
    """Confidence in a finding based on supporting evidence."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    UNKNOWN = "UNKNOWN"


class PolicyOutcome(StrEnum):
    """Evaluation status of a finding or overall security gate."""

    PASS = "PASS"  # noqa: S105
    FAIL = "FAIL"
    WARN = "WARN"
    INCONCLUSIVE = "INCONCLUSIVE"
    EXEMPTED = "EXEMPTED"


class ExitCode(IntEnum):
    """Standardized CLI exit codes."""

    PASSED = 0
    POLICY_VIOLATION = 1
    INCONCLUSIVE = 2
    INVALID_INPUT = 3
    OPERATIONAL_FAILURE = 4
