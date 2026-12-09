"""Integration and unit tests for read-only Git dependency diff intelligence."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import httpx
import pytest

from depveridian.analysis import (
    ChangeKind,
    DependencyDiffEngine,
    VerificationEngine,
    diff_inventories,
    validate_git_ref,
)
from depveridian.cache import SQLiteCache
from depveridian.config import DepveridianSettings
from depveridian.registries import BoundedRegistryHTTPClient
from depveridian.schemas import (
    ConfidenceLevel,
    DependencyInventory,
    DependencyRecord,
    DependencySourceKind,
    Ecosystem,
    FindingCategory,
    SecurityFinding,
    SeverityLevel,
    SignalClassification,
)


def _git(repo: Path, *args: str) -> None:
    git_bin = shutil.which("git")
    assert git_bin is not None
    subprocess.run(  # noqa: S603
        [git_bin, "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )


async def test_git_diff_engine_compares_revisions_readonly(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")

    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\ndependencies = ["requests==2.31.0"]\n',
        encoding="utf-8",
    )
    (repo / "uv.lock").write_text(
        'version = 1\n\n[[package]]\nname = "requests"\nversion = "2.31.0"\n'
        'source = { registry = "https://pypi.org/simple" }\n',
        encoding="utf-8",
    )
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base")
    _git(repo, "branch", "feature")
    _git(repo, "switch", "feature")

    # Upgrade requests, add a missing package, and modify depveridian.yaml without updating uv.lock
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\n'
        'dependencies = ["requests==2.32.3", "hallucinated-helper==1.0.0"]\n',
        encoding="utf-8",
    )
    (repo / "depveridian.yaml").write_text("version: 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "candidate")

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "pypi.org/pypi/requests/json" in url:
            return httpx.Response(
                200,
                json={
                    "info": {
                        "name": "requests",
                        "version": "2.32.3",
                        "project_urls": {"Source": "https://github.com/psf/requests"},
                    },
                    "releases": {
                        "2.31.0": [
                            {"upload_time_iso_8601": "2023-05-22T00:00:00Z", "yanked": False}
                        ],
                        "2.32.3": [
                            {"upload_time_iso_8601": "2024-05-29T00:00:00Z", "yanked": False}
                        ],
                    },
                },
            )
        if "pypi.org/pypi/hallucinated-helper/json" in url:
            return httpx.Response(404)
        if "api.osv.dev" in url:
            return httpx.Response(200, json={"results": [{"vulns": []}]})
        return httpx.Response(404)

    settings = DepveridianSettings(cache_dir=tmp_path / "cache", max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        verifier = VerificationEngine(
            settings=settings,
            http_client=client,
            cache=SQLiteCache(tmp_path / "cache"),
        )
        engine = DependencyDiffEngine(verifier)
        report = await engine.compare_revisions(repo, base_ref="main", head_ref="feature")

    # Verify working branch stayed on 'feature' (read-only) and changes detected
    changes = {(c.normalized_name, c.change_kind) for c in report.changes}
    assert ("hallucinated-helper", ChangeKind.ADDED) in changes
    assert ("requests", ChangeKind.UPGRADED) in changes
    assert report.lockfile_drift_files == ["pyproject.toml"]
    assert report.policy_file_changed is True
    assert any(f.normalized_name == "hallucinated-helper" for f in report.new_findings)
    assert any(f.category is FindingCategory.LOCKFILE_DRIFT for f in report.diff_findings)
    assert any(f.category is FindingCategory.POLICY_VIOLATION for f in report.diff_findings)
    assert report.summary_bullets


def test_diff_inventories_source_change_downgrade_and_pre_existing_findings() -> None:
    base_rec = DependencyRecord(
        raw_declaration="httpx==0.28.1",
        raw_name="httpx",
        normalized_name="httpx",
        ecosystem=Ecosystem.PYPI,
        resolved_version="0.28.1",
    )
    head_rec = DependencyRecord(
        raw_declaration="httpx @ git+https://github.com/org/httpx.git",
        raw_name="httpx",
        normalized_name="httpx",
        ecosystem=Ecosystem.PYPI,
        resolved_version="0.27.0",
        source_kind=DependencySourceKind.GIT,
        source_url="https://github.com/org/httpx.git",
    )
    shared_finding = SecurityFinding(
        finding_id="DV-PYPI-VULNERABILITY-12345678",
        package_name="httpx",
        normalized_name="httpx",
        ecosystem=Ecosystem.PYPI,
        resolved_version="0.27.0",
        category=FindingCategory.VULNERABILITY,
        signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
        severity=SeverityLevel.MEDIUM,
        confidence=ConfidenceLevel.HIGH,
        title="Existing advisory",
        message="Pre-existing issue",
        remediation="Upgrade.",
    )
    report = diff_inventories(
        base_ref="main",
        head_ref="HEAD",
        base_inventory=DependencyInventory(records=[base_rec]),
        head_inventory=DependencyInventory(records=[head_rec]),
        base_findings=[shared_finding],
        head_findings=[shared_finding],
    )
    kinds = {c.change_kind for c in report.changes}
    assert ChangeKind.SOURCE_CHANGED in kinds
    assert ChangeKind.DOWNGRADED in kinds
    assert len(report.pre_existing_findings) == 1
    assert report.new_findings == []


@pytest.mark.parametrize(
    "bad_ref",
    [
        "",
        "--upload-pack=evil",
        "-n",
        "main;rm -rf /",
        "HEAD | cat",
        "main$(whoami)",
        "refs/heads/bad name",
    ],
)
def test_validate_git_ref_blocks_injection(bad_ref: str) -> None:
    with pytest.raises(ValueError):
        validate_git_ref(bad_ref)


def test_lockfile_drift_is_scoped_per_manifest_directory() -> None:
    base_fps = {"pyproject.toml:aaa", "uv.lock:bbb"}
    head_fps = {
        "pyproject.toml:aaa",
        "uv.lock:bbb",
        "examples/sample/requirements.txt:ccc",
    }
    report = diff_inventories(
        base_ref="main",
        head_ref="HEAD",
        base_inventory=DependencyInventory(),
        head_inventory=DependencyInventory(),
        base_file_fingerprints=base_fps,
        head_file_fingerprints=head_fps,
    )
    assert report.lockfile_drift_files == []
