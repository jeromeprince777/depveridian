# Changelog

All notable changes to **Depveridian** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - Unreleased (Ready for Maintainer Tag Approval)

### Added
- Canonical `depveridian` package identity, MIT licensing, architecture/threat/competitive/risk documentation, and contributor guide (`AGENTS.md`).
- Versioned Pydantic v2 schemas (`PackageIdentity`, `DependencyRecord`, `SecurityFinding`, `ScanReport`) with explicit data provenance and Package URL (PURL) support.
- SSRF-safe, bounded async HTTPX client and public registry adapters for PyPI and npm, cleanly distinguishing operational failures (`REGISTRY_UNAVAILABLE`, `RATE_LIMITED`) from missing packages (`NOT_FOUND`, `VERSION_NOT_FOUND`).
- Non-executing manifest and lockfile parsers for Python (`requirements*.txt`, `pyproject.toml`, `uv.lock`) and JavaScript/TypeScript (`package.json`, `package-lock.json`), plus Python AST import analysis.
- Verification engine, explainable RapidFuzz typosquatting heuristics with versioned reference dataset, OSV batch vulnerability intelligence, SPDX license policy evaluation, and SQLite metadata/advisory TTL cache.
- Read-only Git revision dependency diff engine (`depveridian diff`) detecting added/removed/upgraded/downgraded packages, source swaps, lockfile drift, and root policy tampering.
- Declarative YAML security policy engine (`depveridian.yaml`) with allowlists, severity thresholds, and expiring exception enforcement.
- Typer + Rich CLI (`verify`, `scan`, `diff`, `gate`, `explain`, `report`, `sbom`, `demo`, `mcp`, `cache`), deterministic offline demo, Python SDK docs, and pre-commit hooks.
- Local read-only stdio MCP server exposing 8 validated tools via the official `mcp` Python SDK.
- Standalone escaped HTML reports, SARIF 2.1.0 outputs, CycloneDX 1.5 JSON SBOM exports, and reusable GitHub Action (`action.yml`) + PR Dependency Gate workflow.
- Adversarial security boundary test suite, deterministic fixture benchmark suite (`depveridian.benchmark`), SVG visual branding/animation assets, `Dockerfile`, `THIRD_PARTY_NOTICES.md`, and OIDC PyPI release workflow.
