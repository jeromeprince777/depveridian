"""Read-only Git-aware dependency change intelligence engine."""

from __future__ import annotations

import hashlib
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from packaging.version import InvalidVersion, Version

from depveridian.analysis.verification import VerificationBundle, VerificationEngine
from depveridian.parsers import is_supported_manifest_name, parse_target
from depveridian.schemas import (
    ConfidenceLevel,
    DependencyInventory,
    DependencyRecord,
    Ecosystem,
    EvidenceSource,
    FindingCategory,
    PolicyOutcome,
    SecurityFinding,
    SeverityLevel,
    SignalClassification,
    make_finding_id,
)

_SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/~^@{}][A-Za-z0-9._/~^@{}-]*$")
_MANIFEST_NAMES = frozenset({"pyproject.toml", "package.json"})
_LOCKFILE_NAMES = frozenset({"uv.lock", "package-lock.json"})


class ChangeKind(StrEnum):
    """Classification of a dependency delta between two Git revisions."""

    ADDED = "added"
    REMOVED = "removed"
    UPGRADED = "upgraded"
    DOWNGRADED = "downgraded"
    SOURCE_CHANGED = "source_changed"


@dataclass(frozen=True, slots=True)
class DependencyChange:
    """Single dependency difference between baseline and candidate revisions."""

    ecosystem: Ecosystem
    normalized_name: str
    change_kind: ChangeKind
    is_direct: bool
    old_version: str | None = None
    new_version: str | None = None
    old_source: str | None = None
    new_source: str | None = None
    manifest_file: str | None = None


@dataclass(slots=True)
class DependencyDiffReport:
    """Security-focused comparison of dependency inventories and findings across revisions."""

    base_ref: str
    head_ref: str
    base_inventory: DependencyInventory
    head_inventory: DependencyInventory
    changes: list[DependencyChange] = field(default_factory=list)
    lockfile_drift_files: list[str] = field(default_factory=list)
    new_findings: list[SecurityFinding] = field(default_factory=list)
    pre_existing_findings: list[SecurityFinding] = field(default_factory=list)
    diff_findings: list[SecurityFinding] = field(default_factory=list)
    summary_bullets: list[str] = field(default_factory=list)
    policy_file_changed: bool = False


def validate_git_ref(ref: str) -> str:
    """Reject unsafe or option-like Git revision references."""
    cleaned = ref.strip()
    if not cleaned or cleaned.startswith("-") or ".." in cleaned:
        raise ValueError(f"Unsafe or invalid Git ref: {ref!r}")
    if any(ch.isspace() for ch in cleaned) or not _SAFE_GIT_REF_RE.match(cleaned):
        raise ValueError(f"Unsafe or invalid Git ref: {ref!r}")
    if any(bad in cleaned for bad in (";", "|", "&", "$", "`", "\\", ":")):
        raise ValueError(f"Unsafe characters in Git ref: {ref!r}")
    return cleaned


def load_git_revision_inventory(repo_root: Path, rev: str) -> tuple[DependencyInventory, set[str]]:
    """Extract supported dependency manifests at a Git revision into a temp dir without checkout."""
    safe_rev = validate_git_ref(rev)
    resolved_root = repo_root.resolve()
    git_bin = _git_executable()

    tree_proc = subprocess.run(  # noqa: S603
        [git_bin, "-C", str(resolved_root), "ls-tree", "-r", "--name-only", safe_rev],
        capture_output=True,
        text=True,
        check=False,
    )
    if tree_proc.returncode != 0:
        raise ValueError(f"Unable to inspect Git revision {safe_rev!r}: {tree_proc.stderr.strip()}")

    ignored_parts = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build"}
    tracked_paths = [
        line.strip()
        for line in tree_proc.stdout.splitlines()
        if line.strip() and not any(part in ignored_parts for part in Path(line.strip()).parts[:-1])
    ]
    manifest_paths = [
        p
        for p in tracked_paths
        if is_supported_manifest_name(Path(p).name) or p == "depveridian.yaml"
    ]

    file_hashes: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="depveridian-diff-") as tmp:
        tmp_root = Path(tmp)
        for rel in manifest_paths:
            rel_path = Path(rel)
            if rel_path.is_absolute() or ".." in rel_path.parts:
                continue
            show_proc = subprocess.run(  # noqa: S603
                [git_bin, "-C", str(resolved_root), "show", f"{safe_rev}:{rel}"],
                capture_output=True,
                check=False,
            )
            if show_proc.returncode != 0:
                continue
            dest = (tmp_root / rel_path).resolve()
            if not dest.is_relative_to(tmp_root.resolve()):
                continue
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(show_proc.stdout)
            digest = hashlib.sha256(show_proc.stdout).hexdigest()
            file_hashes.add(f"{rel}:{digest}")

        inventory = parse_target(tmp_root)
        return inventory.model_copy(update={"root_path": resolved_root.as_posix()}), file_hashes


def diff_inventories(
    *,
    base_ref: str,
    head_ref: str,
    base_inventory: DependencyInventory,
    head_inventory: DependencyInventory,
    base_findings: list[SecurityFinding] | None = None,
    head_findings: list[SecurityFinding] | None = None,
    base_file_fingerprints: set[str] | None = None,
    head_file_fingerprints: set[str] | None = None,
) -> DependencyDiffReport:
    """Compare baseline and candidate dependency inventories and separate new findings."""
    base_map = _index_records(base_inventory.records)
    head_map = _index_records(head_inventory.records)

    changes: list[DependencyChange] = []
    for key in sorted(set(base_map) | set(head_map)):
        eco, norm_name = key
        old_rec = base_map.get(key)
        new_rec = head_map.get(key)

        if old_rec is None and new_rec is not None:
            changes.append(
                DependencyChange(
                    ecosystem=eco,
                    normalized_name=norm_name,
                    change_kind=ChangeKind.ADDED,
                    is_direct=new_rec.is_direct,
                    new_version=new_rec.resolved_version or new_rec.version_constraint,
                    new_source=new_rec.source_kind.value,
                    manifest_file=new_rec.location.file_path if new_rec.location else None,
                )
            )
            continue

        if old_rec is not None and new_rec is None:
            changes.append(
                DependencyChange(
                    ecosystem=eco,
                    normalized_name=norm_name,
                    change_kind=ChangeKind.REMOVED,
                    is_direct=old_rec.is_direct,
                    old_version=old_rec.resolved_version or old_rec.version_constraint,
                    old_source=old_rec.source_kind.value,
                    manifest_file=old_rec.location.file_path if old_rec.location else None,
                )
            )
            continue

        if old_rec is None or new_rec is None:
            continue

        if (
            old_rec.source_kind != new_rec.source_kind
            or old_rec.source_url != new_rec.source_url
            or old_rec.registry_source != new_rec.registry_source
        ):
            changes.append(
                DependencyChange(
                    ecosystem=eco,
                    normalized_name=norm_name,
                    change_kind=ChangeKind.SOURCE_CHANGED,
                    is_direct=new_rec.is_direct,
                    old_version=old_rec.resolved_version or old_rec.version_constraint,
                    new_version=new_rec.resolved_version or new_rec.version_constraint,
                    old_source=old_rec.source_url or old_rec.source_kind.value,
                    new_source=new_rec.source_url or new_rec.source_kind.value,
                    manifest_file=new_rec.location.file_path if new_rec.location else None,
                )
            )

        old_ver = old_rec.resolved_version or old_rec.version_constraint
        new_ver = new_rec.resolved_version or new_rec.version_constraint
        if old_ver and new_ver and old_ver != new_ver:
            cmp = _compare_versions(old_ver, new_ver)
            if cmp != 0:
                changes.append(
                    DependencyChange(
                        ecosystem=eco,
                        normalized_name=norm_name,
                        change_kind=ChangeKind.UPGRADED if cmp < 0 else ChangeKind.DOWNGRADED,
                        is_direct=new_rec.is_direct,
                        old_version=old_ver,
                        new_version=new_ver,
                        manifest_file=new_rec.location.file_path if new_rec.location else None,
                    )
                )

    lockfile_drift_files = _detect_lockfile_drift(base_file_fingerprints, head_file_fingerprints)
    policy_changed = _detect_policy_file_change(base_file_fingerprints, head_file_fingerprints)

    base_keys = {_finding_signature(f) for f in (base_findings or [])}
    new_findings: list[SecurityFinding] = []
    pre_existing: list[SecurityFinding] = []
    for finding in head_findings or []:
        if _finding_signature(finding) in base_keys:
            pre_existing.append(finding)
        else:
            new_findings.append(finding)

    diff_findings = _build_diff_findings(
        changes=changes,
        lockfile_drift_files=lockfile_drift_files,
        policy_changed=policy_changed,
    )
    summary_bullets = _build_summary_bullets(changes, new_findings, lockfile_drift_files)

    return DependencyDiffReport(
        base_ref=base_ref,
        head_ref=head_ref,
        base_inventory=base_inventory,
        head_inventory=head_inventory,
        changes=changes,
        lockfile_drift_files=lockfile_drift_files,
        new_findings=new_findings,
        pre_existing_findings=pre_existing,
        diff_findings=diff_findings,
        summary_bullets=summary_bullets,
        policy_file_changed=policy_changed,
    )


class DependencyDiffEngine:
    """High-level orchestrator for Git revision dependency comparison and verification."""

    def __init__(self, verification_engine: VerificationEngine | None = None) -> None:
        self._verifier = verification_engine or VerificationEngine()

    async def compare_revisions(
        self,
        repo_root: Path,
        *,
        base_ref: str,
        head_ref: str,
    ) -> DependencyDiffReport:
        """Compare dependency inventories and verification findings between Git revisions."""
        base_inv, base_fps = load_git_revision_inventory(repo_root, base_ref)
        head_inv, head_fps = load_git_revision_inventory(repo_root, head_ref)

        base_bundle: VerificationBundle = await self._verifier.verify_inventory(base_inv)
        head_bundle: VerificationBundle = await self._verifier.verify_inventory(head_inv)

        return diff_inventories(
            base_ref=base_ref,
            head_ref=head_ref,
            base_inventory=base_inv,
            head_inventory=head_inv,
            base_findings=base_bundle.findings,
            head_findings=head_bundle.findings,
            base_file_fingerprints=base_fps,
            head_file_fingerprints=head_fps,
        )


def _git_executable() -> str:
    git_bin = shutil.which("git")
    if not git_bin:
        raise RuntimeError("git executable not found on PATH")
    return git_bin


def _index_records(
    records: list[DependencyRecord],
) -> dict[tuple[Ecosystem, str], DependencyRecord]:
    # Prefer lockfile-resolved entries when both manifest and lockfile contain the package.
    indexed: dict[tuple[Ecosystem, str], DependencyRecord] = {}
    for rec in records:
        key = (rec.ecosystem, rec.normalized_name)
        existing = indexed.get(key)
        if existing is None or (not existing.resolved_version and rec.resolved_version):
            indexed[key] = rec
    return indexed


def _compare_versions(old_ver: str, new_ver: str) -> int:
    try:
        v_old = Version(old_ver.lstrip("v=~^<>"))
        v_new = Version(new_ver.lstrip("v=~^<>"))
    except InvalidVersion:
        if old_ver == new_ver:
            return 0
        return -1 if old_ver < new_ver else 1
    if v_old < v_new:
        return -1
    if v_old > v_new:
        return 1
    return 0


def _detect_lockfile_drift(
    base_fps: set[str] | None,
    head_fps: set[str] | None,
) -> list[str]:
    if not base_fps or not head_fps:
        return []

    def split_fp(fps: set[str]) -> dict[str, str]:
        out: dict[str, str] = {}
        for item in fps:
            path, _, sig = item.partition(":")
            out[path] = sig
        return out

    base_map = split_fp(base_fps)
    head_map = split_fp(head_fps)
    all_paths = set(base_map) | set(head_map)

    lockfiles_by_dir: dict[str, set[str]] = {}
    for p in all_paths:
        if Path(p).name in _LOCKFILE_NAMES:
            lockfiles_by_dir.setdefault(Path(p).parent.as_posix(), set()).add(p)
    if not lockfiles_by_dir:
        return []

    changed_lockfiles_by_dir: dict[str, set[str]] = {}
    for p in all_paths:
        if Path(p).name in _LOCKFILE_NAMES and base_map.get(p) != head_map.get(p):
            changed_lockfiles_by_dir.setdefault(Path(p).parent.as_posix(), set()).add(p)

    drifted_manifests: list[str] = []
    for p in sorted(all_paths):
        is_manifest = Path(p).name in _MANIFEST_NAMES or Path(p).name.startswith("requirements")
        if not is_manifest or base_map.get(p) == head_map.get(p):
            continue
        parent_key = Path(p).parent.as_posix()
        if parent_key in lockfiles_by_dir and parent_key not in changed_lockfiles_by_dir:
            drifted_manifests.append(p)
    return drifted_manifests


def _detect_policy_file_change(
    base_fps: set[str] | None,
    head_fps: set[str] | None,
) -> bool:
    if base_fps is None or head_fps is None:
        return False
    base_policy = {fp for fp in base_fps if fp.partition(":")[0] == "depveridian.yaml"}
    head_policy = {fp for fp in head_fps if fp.partition(":")[0] == "depveridian.yaml"}
    return base_policy != head_policy


def _finding_signature(
    finding: SecurityFinding,
) -> tuple[Ecosystem, str, FindingCategory, str | None]:
    return (
        finding.ecosystem,
        finding.normalized_name,
        finding.category,
        finding.resolved_version,
    )


def _build_diff_findings(
    *,
    changes: list[DependencyChange],
    lockfile_drift_files: list[str],
    policy_changed: bool,
) -> list[SecurityFinding]:
    out: list[SecurityFinding] = []
    if lockfile_drift_files:
        joined = ", ".join(lockfile_drift_files)
        out.append(
            SecurityFinding(
                finding_id=make_finding_id(
                    Ecosystem.PYPI,
                    FindingCategory.LOCKFILE_DRIFT,
                    "lockfile-drift",
                    joined,
                ),
                package_name="lockfile-sync",
                normalized_name="lockfile-sync",
                ecosystem=Ecosystem.PYPI,
                category=FindingCategory.LOCKFILE_DRIFT,
                signal_classification=SignalClassification.POLICY_VIOLATION,
                severity=SeverityLevel.MEDIUM,
                confidence=ConfidenceLevel.HIGH,
                title="Manifest dependency changes without lockfile update",
                message=(
                    f"Manifest file(s) changed ({joined}) without updating the corresponding "
                    "lockfile."
                ),
                evidence={"changed_manifests": lockfile_drift_files},
                evidence_sources=[EvidenceSource(name="Git Dependency Diff Engine")],
                affected_file=lockfile_drift_files[0],
                remediation=(
                    "Regenerate and commit the lockfile so resolved versions match manifests."
                ),
                policy_outcome=PolicyOutcome.WARN,
            )
        )

    for ch in changes:
        if ch.change_kind is ChangeKind.SOURCE_CHANGED:
            out.append(
                SecurityFinding(
                    finding_id=make_finding_id(
                        ch.ecosystem,
                        FindingCategory.DEPENDENCY_CHANGE,
                        ch.normalized_name,
                        "source-changed",
                    ),
                    package_name=ch.normalized_name,
                    normalized_name=ch.normalized_name,
                    ecosystem=ch.ecosystem,
                    resolved_version=ch.new_version,
                    category=FindingCategory.DEPENDENCY_CHANGE,
                    signal_classification=SignalClassification.HEURISTIC_WARNING,
                    severity=SeverityLevel.MEDIUM,
                    confidence=ConfidenceLevel.HIGH,
                    title=f"Dependency source changed for {ch.normalized_name}",
                    message=(
                        f"Source for '{ch.normalized_name}' changed from '{ch.old_source}' "
                        f"to '{ch.new_source}'."
                    ),
                    evidence={"old_source": ch.old_source, "new_source": ch.new_source},
                    evidence_sources=[EvidenceSource(name="Git Dependency Diff Engine")],
                    affected_file=ch.manifest_file,
                    remediation="Confirm the new dependency source is intentional and trusted.",
                    policy_outcome=PolicyOutcome.WARN,
                )
            )

    if policy_changed:
        out.append(
            SecurityFinding(
                finding_id=make_finding_id(
                    Ecosystem.PYPI,
                    FindingCategory.POLICY_VIOLATION,
                    "depveridian.yaml",
                    "modified",
                ),
                package_name="depveridian.yaml",
                normalized_name="depveridian.yaml",
                ecosystem=Ecosystem.PYPI,
                category=FindingCategory.POLICY_VIOLATION,
                signal_classification=SignalClassification.POLICY_VIOLATION,
                severity=SeverityLevel.HIGH,
                confidence=ConfidenceLevel.HIGH,
                title="Security policy file depveridian.yaml modified in candidate revision",
                message=(
                    "The candidate revision modifies depveridian.yaml. Evaluate untrusted PRs "
                    "against the trusted baseline policy before accepting policy changes."
                ),
                evidence={"policy_file_changed": True},
                evidence_sources=[EvidenceSource(name="Git Dependency Diff Engine")],
                affected_file="depveridian.yaml",
                remediation=(
                    "Have security maintainers review depveridian.yaml modifications separately."
                ),
                policy_outcome=PolicyOutcome.WARN,
            )
        )

    return out


def _build_summary_bullets(
    changes: list[DependencyChange],
    new_findings: list[SecurityFinding],
    lockfile_drift_files: list[str],
) -> list[str]:
    added = sum(1 for c in changes if c.change_kind is ChangeKind.ADDED)
    upgraded = sum(1 for c in changes if c.change_kind is ChangeKind.UPGRADED)
    downgraded = sum(1 for c in changes if c.change_kind is ChangeKind.DOWNGRADED)
    removed = sum(1 for c in changes if c.change_kind is ChangeKind.REMOVED)
    bullets: list[str] = []
    if added:
        bullets.append(f"{added} new dependency(ies) introduced")
    if upgraded:
        bullets.append(f"{upgraded} package(s) upgraded")
    if downgraded:
        bullets.append(f"{downgraded} package(s) downgraded")
    if removed:
        bullets.append(f"{removed} package(s) removed")
    if lockfile_drift_files:
        bullets.append("Manifest changed without corresponding lockfile update")
    vuln_new = sum(1 for f in new_findings if f.category is FindingCategory.VULNERABILITY)
    unverified_new = sum(
        1
        for f in new_findings
        if f.category
        in {
            FindingCategory.MISSING_PACKAGE,
            FindingCategory.OPERATIONAL_FAILURE,
            FindingCategory.PRIVATE_OR_UNVERIFIED,
        }
    )
    if vuln_new:
        bullets.append(f"{vuln_new} newly introduced vulnerability advisory(ies)")
    if unverified_new:
        bullets.append(f"{unverified_new} new package(s) missing or unverified")
    if not bullets:
        bullets.append("No dependency changes detected")
    return bullets
