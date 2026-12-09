# AGENTS.md — Autonomous & Contributor Engineering Guide

## Project Identity

- **Product:** Depveridian (`depveridian`)
- **Purpose:** Open-source software supply chain verification toolkit protecting developers and AI coding agents from nonexistent packages, typosquatting, known vulnerabilities, and risky dependency changes before installation.
- **License:** MIT

## Repository Layout

- `src/depveridian/schemas/`: Versioned Pydantic v2 data models (`PackageIdentity`, `DependencyRecord`, `SecurityFinding`, `ScanReport`).
- `src/depveridian/registries/`: Bounded, SSRF-safe async HTTPX adapters for PyPI and npm.
- `src/depveridian/parsers/`: Non-executing Python and JS/TS manifest & lockfile parsers.
- `src/depveridian/analysis/`: Verification engine, Python AST import analyzer, RapidFuzz similarity engine, risk assessor, and read-only Git diff engine.
- `src/depveridian/intelligence/`: OSV batch advisory client and SPDX license analyzer.
- `src/depveridian/policies/`: Safe YAML policy loader, exception/expiry engine, and exit-code mapper.
- `src/depveridian/cache/`: SQLite metadata & advisory cache with explicit TTL and stale indicators.
- `src/depveridian/reporters/`: Terminal (Rich), JSON, Markdown, HTML (escaped), SARIF 2.1.0, and CycloneDX SBOM emitters.
- `src/depveridian/cli.py`: Typer CLI entrypoint (`depveridian`).
- `src/depveridian/mcp_server.py`: Read-only stdio MCP server.

## Mandatory Security & Quality Invariants

1. **Read-only scanning:** Never install dependencies, run package managers, or execute target repository code during verification, diffing, or MCP calls.
2. **Operational vs missing distinction:** Never classify registry timeouts, 5xx errors, or rate limits as `NOT_FOUND` or hallucinated packages.
3. **Safe parsing & rendering:** Always use `yaml.safe_load`, parameterized SQLite queries, strict workspace path containment, trusted-registry SSRF checks, and HTML escaping of untrusted metadata.
4. **Honest risk language:** Separate confirmed advisories, policy violations, heuristic warnings, missing information, and operational failures.

## Standard Verification Commands

```bash
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run pyright
uv run pytest --cov=depveridian
uv build
```

## Git Workflow

- Develop every issue on a dedicated branch off synchronized `main` using Conventional Commits.
- Reference the linked issue (`Closes #NUMBER`) in every Pull Request.
- Never push feature work directly to `main`, never bypass failing CI checks, and never merge PRs autonomously without maintainer review.
