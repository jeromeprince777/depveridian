# ADR 0001: Core Architecture, Stack, and Security Boundaries

- **Status:** Accepted
- **Date:** 2026-12-08

## Context

Depveridian targets developers, CI/CD pipelines, and AI coding agents needing pre-install verification, hallucination/typosquatting detection, OSV vulnerability scanning, Git dependency diffing, and MCP tool integration without paid APIs or mandatory cloud backends.

## Decisions

1. **Language & Packaging:** Python 3.12+ managed with `uv`, Hatchling build backend, Ruff for linting/formatting, Pyright for static type checking, and Pytest + pytest-cov for testing.
2. **Core Libraries:** Typer + Rich (CLI), Pydantic v2 (versioned schemas), HTTPX (async bounded registry/OSV client), SQLite (`sqlite3` stdlib for local caching), PyYAML (`yaml.safe_load`), `packaging` (PEP 440/503/508), `packageurl-python` (PURL), `rapidfuzz` (similarity), and official `mcp` Python SDK (stdio MCP server).
3. **Authoritative Intelligence Reuse:** Reuse PyPI JSON/Index APIs, npm Registry API, OSV API (`/v1/querybatch`), SPDX identifiers, SARIF 2.1.0, and CycloneDX rather than maintaining a proprietary vulnerability database.
4. **Read-Only & Non-Executing Boundary:** Never run target package managers (`pip`, `npm`, `uv`), build hooks, or shell commands during scanning or MCP operations.

## Consequences

- Zero cloud accounts, API keys, or external services (Redis/Postgres) are required for local CLI, offline demo, CI gates, or MCP usage.
- Exact vulnerability matching depends on resolved lockfiles (`uv.lock`, `package-lock.json`, etc.); unresolved ranges explicitly report incomplete coverage.
