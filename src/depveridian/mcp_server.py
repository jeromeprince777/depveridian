"""Read-only stdio Model Context Protocol (MCP) server for AI coding agents."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.types import ToolAnnotations

from depveridian import __version__
from depveridian.analysis import DependencyDiffEngine, VerificationEngine
from depveridian.cache import SQLiteCache
from depveridian.config import DepveridianSettings
from depveridian.intelligence import OSVClient
from depveridian.parsers.common import ensure_within_root
from depveridian.policies import PolicyEvaluator, load_default_policy, load_policy_file
from depveridian.registries import (
    BoundedRegistryHTTPClient,
    NpmRegistryAdapter,
    PyPIRegistryAdapter,
)
from depveridian.reporters import build_scan_report
from depveridian.schemas import Ecosystem, ScanReport

_READ_ONLY_ANNOTATIONS = ToolAnnotations(
    read_only_hint=True,
    destructive_hint=False,
    idempotent_hint=True,
)


def create_mcp_server(
    *,
    workspace_root: Path | None = None,
    settings: DepveridianSettings | None = None,
    http_client: BoundedRegistryHTTPClient | None = None,
) -> MCPServer:
    """Create a narrowly scoped, read-only Depveridian MCP server."""
    env_root = os.environ.get("DEPVERIDIAN_WORKSPACE_ROOT")
    resolved_root = (workspace_root or (Path(env_root) if env_root else Path.cwd())).resolve()
    cfg = settings or DepveridianSettings.from_env()
    cache = SQLiteCache(cfg.cache_dir, default_ttl_seconds=cfg.cache_ttl_seconds)

    server = MCPServer(
        name="depveridian",
        title="Depveridian Supply Chain Verification",
        instructions=(
            "Read-only dependency verification server. Use these tools to check package "
            "existence, versions, OSV advisories, diffs, and policies before recommending installs."
        ),
        version=__version__,
    )

    def _resolve_workspace_path(raw_path: str) -> Path:
        candidate = Path(raw_path)
        joined = candidate if candidate.is_absolute() else (resolved_root / candidate)
        return ensure_within_root(joined, resolved_root)

    def _parse_ecosystem(raw: str) -> Ecosystem:
        try:
            return Ecosystem(raw.strip().lower())
        except ValueError as exc:
            raise ValueError(f"Unsupported ecosystem {raw!r}; expected 'pypi' or 'npm'") from exc

    def _make_engine() -> VerificationEngine:
        return VerificationEngine(settings=cfg, http_client=http_client, cache=cache)

    @server.tool(
        name="verify_package",
        description=(
            "Verify whether a package exists in PyPI or npm before recommending installation."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def verify_package(package_name: str, ecosystem: str = "pypi") -> dict[str, Any]:
        eco = _parse_ecosystem(ecosystem)
        engine = _make_engine()
        bundle = await engine.verify_package(package_name, eco)
        evaluation = PolicyEvaluator(load_default_policy()).evaluate_bundle(bundle)
        report = build_scan_report(
            target=f"{eco.value}:{package_name}",
            bundle=bundle,
            evaluation=evaluation,
        )
        return report.model_dump(mode="json")

    @server.tool(
        name="verify_package_version",
        description=(
            "Verify whether a specific package version exists and check advisories/signals."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def verify_package_version(
        package_name: str,
        version: str,
        ecosystem: str = "pypi",
    ) -> dict[str, Any]:
        if not version.strip():
            raise ValueError("version must be a non-empty string")
        eco = _parse_ecosystem(ecosystem)
        engine = _make_engine()
        bundle = await engine.verify_package(package_name, eco, version=version.strip())
        evaluation = PolicyEvaluator(load_default_policy()).evaluate_bundle(bundle)
        report = build_scan_report(
            target=f"{eco.value}:{package_name}@{version.strip()}",
            bundle=bundle,
            evaluation=evaluation,
        )
        return report.model_dump(mode="json")

    @server.tool(
        name="inspect_package_metadata",
        description=(
            "Retrieve normalized registry metadata (versions, license, repo, deprecation/yanked)."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def inspect_package_metadata(
        package_name: str,
        ecosystem: str = "pypi",
        version: str | None = None,
    ) -> dict[str, Any]:
        eco = _parse_ecosystem(ecosystem)
        owns_client = http_client is None
        client = http_client if http_client is not None else BoundedRegistryHTTPClient(cfg)
        try:
            adapter = (
                PyPIRegistryAdapter(client, cfg)
                if eco is Ecosystem.PYPI
                else NpmRegistryAdapter(client, cfg)
            )
            meta = await adapter.verify_package(package_name, version=version)
            return meta.model_dump(mode="json")
        finally:
            if owns_client:
                await client.aclose()

    @server.tool(
        name="check_package_vulnerabilities",
        description="Check an exact package version against OSV vulnerability intelligence.",
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def check_package_vulnerabilities(
        package_name: str,
        version: str,
        ecosystem: str = "pypi",
    ) -> dict[str, Any]:
        if not version.strip():
            raise ValueError("Exact resolved version is required for OSV vulnerability checks")
        eco = _parse_ecosystem(ecosystem)
        owns_client = http_client is None
        client = http_client if http_client is not None else BoundedRegistryHTTPClient(cfg)
        try:
            advisories, err = await OSVClient(client, cfg).query_package(
                eco, package_name.strip(), version.strip()
            )
            return {
                "ecosystem": eco.value,
                "package_name": package_name.strip(),
                "version": version.strip(),
                "advisories": [a.model_dump(mode="json") for a in advisories],
                "operational_error": err,
                "scope_note": (
                    "Zero matching OSV advisories means no known vulnerabilities detected in "
                    "current OSV scope, not a guarantee of safety."
                ),
            }
        finally:
            if owns_client:
                await client.aclose()

    @server.tool(
        name="compare_dependency_changes",
        description=(
            "Compare dependency inventories and new findings between two Git revisions (read-only)."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def compare_dependency_changes(
        base_ref: str = "main",
        head_ref: str = "HEAD",
        repo_path: str = ".",
    ) -> dict[str, Any]:
        safe_repo = _resolve_workspace_path(repo_path)
        diff_engine = DependencyDiffEngine(_make_engine())
        diff_report = await diff_engine.compare_revisions(
            safe_repo, base_ref=base_ref, head_ref=head_ref
        )
        evaluation = PolicyEvaluator(load_default_policy()).evaluate_diff(diff_report)
        scan_report = build_scan_report(
            target=f"{safe_repo.name} ({base_ref}..{head_ref})",
            diff_report=diff_report,
            evaluation=evaluation,
        )
        return {
            "report": scan_report.model_dump(mode="json"),
            "summary_bullets": diff_report.summary_bullets,
            "lockfile_drift_files": diff_report.lockfile_drift_files,
            "policy_file_changed": diff_report.policy_file_changed,
        }

    @server.tool(
        name="evaluate_dependency_policy",
        description=(
            "Evaluate a manifest or directory inside workspace_root against depveridian.yaml."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def evaluate_dependency_policy(
        target_path: str = ".",
        policy_path: str | None = None,
    ) -> dict[str, Any]:
        safe_target = _resolve_workspace_path(target_path)
        if policy_path is not None:
            safe_policy = _resolve_workspace_path(policy_path)
            policy_cfg = load_policy_file(safe_policy)
        else:
            default_yaml = resolved_root / "depveridian.yaml"
            policy_cfg = (
                load_policy_file(default_yaml) if default_yaml.is_file() else load_default_policy()
            )

        engine = VerificationEngine(
            settings=cfg,
            http_client=http_client,
            cache=cache,
            private_patterns=policy_cfg.registries.private_patterns,
            scan_vulnerabilities=policy_cfg.vulnerabilities.scan_resolved_versions,
            check_similarity=policy_cfg.typosquatting.enabled,
        )
        bundle = await engine.verify_target(safe_target)
        evaluation = PolicyEvaluator(policy_cfg).evaluate_bundle(bundle)
        report = build_scan_report(
            target=safe_target.relative_to(resolved_root).as_posix() or ".",
            bundle=bundle,
            evaluation=evaluation,
        )
        return report.model_dump(mode="json")

    @server.tool(
        name="scan_dependency_manifest",
        description=(
            "Scan a manifest/lockfile or directory inside workspace_root without executing code."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    async def scan_dependency_manifest(manifest_path: str = ".") -> dict[str, Any]:
        return await evaluate_dependency_policy(target_path=manifest_path, policy_path=None)

    @server.tool(
        name="explain_security_finding",
        description=(
            "Explain a finding ID structure or inspect full finding details from a workspace "
            "report JSON."
        ),
        annotations=_READ_ONLY_ANNOTATIONS,
    )
    def explain_security_finding(
        finding_id: str,
        report_path: str | None = None,
    ) -> dict[str, Any]:
        cleaned_id = finding_id.strip()
        if report_path is not None:
            safe_report = _resolve_workspace_path(report_path)
            report_obj = ScanReport.model_validate_json(safe_report.read_text(encoding="utf-8"))
            match = next((f for f in report_obj.findings if f.finding_id == cleaned_id), None)
            if match is None:
                raise ValueError(f"Finding ID {cleaned_id!r} not found in report")
            return match.model_dump(mode="json")

        parts = cleaned_id.split("-")
        if len(parts) < 4 or parts[0] != "DV":
            raise ValueError(
                f"Invalid finding ID format {cleaned_id!r}; expected DV-<ECO>-<CATEGORY>-<HASH>"
            )
        return {
            "finding_id": cleaned_id,
            "ecosystem": parts[1].lower(),
            "category": "-".join(parts[2:-1]).lower(),
            "note": (
                "Supply report_path within workspace to retrieve full evidence and remediation."
            ),
        }

    return server
