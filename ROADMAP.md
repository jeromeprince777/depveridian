# Depveridian Roadmap

## v0.1.0 — Core Verification & Agent Security MVP (P0 & P1)

### P0 — Essential MVP
- PyPI and npm registry verification adapters (`EXISTS`, `NOT_FOUND`, `VERSION_NOT_FOUND`, `PRIVATE_OR_UNVERIFIED`, `REGISTRY_UNAVAILABLE`, `RATE_LIMITED`)
- Python (`requirements.txt`, `pyproject.toml`, `uv.lock`) and JavaScript/TypeScript (`package.json`, `package-lock.json`) parsers
- Pre-install verification, install-command inspection, and Python AST import inspection
- Explainable RapidFuzz typosquatting similarity engine
- OSV batch vulnerability scanning on exact resolved versions
- Read-only Git dependency diff intelligence
- Configurable YAML policy engine with expiring documented exceptions
- Rich terminal, JSON, and Markdown reports + deterministic offline `depveridian demo`
- Reusable GitHub Action security gate

### P1 — Extended MVP
- Read-only stdio MCP server for AI coding agents
- SQLite metadata & advisory cache with stale-data indicators
- SPDX license identification and compliance rules
- Standalone escaped HTML, SARIF 2.1.0, and CycloneDX SBOM reports

## Post-v0.1.0 (P2)
- Additional ecosystems: Rust (`crates.io`), Go modules, Maven, NuGet, RubyGems
- Provenance/attestation verification & dependency confusion analysis
- Optional OpenSSF Scorecard integration
- VS Code extension and local web dashboard
