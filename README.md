<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/branding/hero-banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="assets/branding/hero-banner-light.svg" />
  <img alt="Depveridian — Trust your dependencies. Verify before you install." src="assets/branding/hero-banner-dark.svg" width="100%" />
</picture>

<br />
<br />

[![CI](https://github.com/jeromeprince777/depveridian/actions/workflows/ci.yml/badge.svg)](https://github.com/jeromeprince777/depveridian/actions/workflows/ci.yml)
[![Security](https://github.com/jeromeprince777/depveridian/actions/workflows/security.yml/badge.svg)](https://github.com/jeromeprince777/depveridian/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-10B981.svg?style=flat-square)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-059669.svg?style=flat-square)](pyproject.toml)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20Linux-0F2E22.svg?style=flat-square)](.github/workflows/ci.yml)
[![GitHub Stars](https://img.shields.io/github/stars/jeromeprince777/depveridian?style=flat-square&color=10B981)](https://github.com/jeromeprince777/depveridian/stargazers)

**Open-source software supply chain verification toolkit for developers, CI pipelines, and AI coding agents.**

[Quick Start](#quick-start) · [Why Depveridian](#why-depveridian) · [CLI Reference](#cli-reference) · [MCP Integration](#mcp-integration) · [GitHub Action](#github-actions-integration) · [Architecture](#architecture) · [Security Model](#security-and-privacy)

</div>

---

## Real Terminal Demonstration

Run `depveridian demo` anywhere with zero network access, credentials, or external services to inspect deterministic pre-install verification, AI hallucination / missing-package checks, typosquat heuristics, OSV vulnerability matching, and Git diff reporting:

<div align="center">
  <img src="assets/animations/terminal-demo.svg" alt="Depveridian offline demo terminal session" width="100%" />
</div>

<details>
<summary>View raw Rich console SVG capture & standalone HTML report preview</summary>

- Real Rich terminal SVG capture: [`assets/screenshots/terminal-demo-rich.svg`](assets/screenshots/terminal-demo-rich.svg)
- Self-contained escaped HTML report sample: [`assets/screenshots/demo-report.html`](assets/screenshots/demo-report.html)

<img src="assets/screenshots/html-report-preview.svg" alt="Depveridian standalone HTML security report preview" width="100%" />

</details>

---

## Problem Statement

Modern software teams install open-source packages proposed by AI coding assistants, transitive lockfiles, and fast-moving pull requests. Generic vulnerability scanners only evaluate *known CVEs after installation or resolution*; they rarely catch:

- **Nonexistent or hallucinated package recommendations** before `pip install` or `npm install` runs (slopsquatting exposure).
- **Suspicious package-name lookalikes** resembling established dependencies.
- **Registry operational failures** silently masked as missing packages or clean passes.
- **Lockfile drift and policy tampering** inside untrusted pull requests.

**Depveridian** verifies package identity, metadata, name similarity, known advisories, licenses, and Git revision deltas **before** anything is installed or executed.

---

## Why Depveridian

Depveridian combines complementary checks into one read-only workflow rather than acting as another standalone CVE list scanner:

| Capability | Depveridian | Traditional Advisory Scanners (`pip-audit`, `npm audit`, `OSV-Scanner`) |
|---|---|---|
| Pre-install registry existence & version verification (`PyPI`, `npm`) | Built-in (`EXISTS`, `NOT_FOUND`, `VERSION_NOT_FOUND`, `REGISTRY_UNAVAILABLE`) | Primarily resolved lockfile scanning |
| Non-executing AST import vs manifest audit | Built-in (`--scan-imports` offline Python AST mapper) | Not included |
| Explainable typosquatting heuristics | RapidFuzz + confusable checks against versioned reference datasets | Not included |
| Base vs Head Git revision dependency & diff gate | Native read-only `git show` diffing + policy-tamper & lockfile-drift detection | Separate external wrappers |
| Read-only AI Coding Agent MCP Server | Official MCP SDK stdio server (`verify_package`, `scan_dependency_manifest`, ...) | Typically CLI/CI-only |
| Deterministic offline demo & fixture benchmark | `depveridian demo` + `depveridian.benchmark` | Network-bound |

See [docs/competitive-analysis.md](docs/competitive-analysis.md) for detailed comparisons with Socket, OSV-Scanner, pip-audit, npm audit, OpenSSF Scorecard, and package-hallucination checkers.

---

## Installation

### From Source (Repository / `uv`)

```bash
git clone https://github.com/jeromeprince777/depveridian.git
cd depveridian
uv sync --locked
uv run depveridian --version
uv run depveridian demo
```

### Target End-User Installation (`v0.1.0`)

```bash
uv tool install depveridian
depveridian demo
depveridian scan .
```

> Local offline testing with synthetic fixtures works out of the box with no API keys, cloud accounts, or Redis instances.

---

## Quick Start

```bash
# 1. Deterministic offline demo (zero network, zero credentials)
depveridian demo

# 2. Verify a proposed package before running pip/npm install
depveridian verify requests --ecosystem pypi
depveridian verify express --ecosystem npm --version 4.21.2

# 3. Scan manifests & lockfiles without executing setup scripts
depveridian scan examples/sample-project

# 4. Enforce a declarative security policy gate
depveridian gate examples/sample-project --policy examples/sample-project/depveridian.yaml

# 5. Compare dependency changes and new risks across Git revisions
depveridian diff --base main --head HEAD --policy depveridian.example.yaml --format markdown

# 6. Export standalone HTML, SARIF 2.1.0, or CycloneDX 1.5 SBOM reports
depveridian report examples/sample-project --format html --output depveridian-report.html
depveridian report examples/sample-project --format sarif --output depveridian.sarif
depveridian sbom examples/sample-project --output depveridian.sbom.json
```

---

## Verification Pipeline & PR Gate

<div align="center">
  <img src="assets/animations/verification-pipeline.svg" alt="Depveridian 5-stage verification pipeline" width="100%" />
</div>

<br />

<div align="center">
  <img src="assets/animations/security-gate.svg" alt="Depveridian PR dependency security gate" width="100%" />
</div>

### Key Capabilities

- **Read-Only Manifest & Lockfile Parsing:** Supports `requirements*.txt`, `pyproject.toml`, `uv.lock`, `package.json`, and `package-lock.json` (`v1`/`v2`/`v3`) without running `pip`, `uv`, `npm`, or `setup.py`.
- **Distinguished Verification Statuses:** Explicitly separates `EXISTS`, `NOT_FOUND`, `VERSION_NOT_FOUND`, `PRIVATE_OR_UNVERIFIED`, `REGISTRY_UNAVAILABLE`, `RATE_LIMITED`, `INVALID_PACKAGE_NAME`, and `UNSUPPORTED_SOURCE`. Timeouts never masquerade as hallucinated packages.
- **OSV Batch Vulnerability Matching:** Queries `api.osv.dev` in batches for exact resolved versions, deduplicates aliases (`CVE` / `GHSA`), filters withdrawn advisories, and explicitly flags unresolved version ranges as incomplete coverage.
- **SPDX License Intelligence:** Parses compound SPDX expressions and checks organization allow/deny lists with clear disclaimers (informational output, not legal advice).
- **SQLite TTL Cache:** Parameterized SQLite cache with configurable freshness windows, `--offline` support, and explicit stale-cache warnings.
- **Python SDK & Pre-commit:** Embeddable async verification API documented in [docs/sdk.md](docs/sdk.md) and pre-commit hooks in [.pre-commit-hooks.yaml](.pre-commit-hooks.yaml).

---

## Architecture

<div align="center">
  <img src="assets/branding/architecture-diagram.svg" alt="Depveridian architecture diagram" width="100%" />
</div>

Every finding uses versioned Pydantic v2 schemas (`PackageIdentity`, `DependencyRecord`, `SecurityFinding`, `ScanReport`) shared uniformly across the CLI, SDK, HTML/Markdown/JSON/SARIF reporters, and MCP server. See [docs/architecture.md](docs/architecture.md) and [docs/decisions/0001-architecture-and-stack.md](docs/decisions/0001-architecture-and-stack.md).

---

## MCP Integration

Start the read-only local stdio MCP server:

```bash
depveridian mcp --workspace .
```

Exposed read-only MCP tools:

- `verify_package`
- `verify_package_version`
- `inspect_package_metadata`
- `check_package_vulnerabilities`
- `compare_dependency_changes`
- `evaluate_dependency_policy`
- `scan_dependency_manifest`
- `explain_security_finding`

Workspace file paths are strictly contained to `--workspace`, arbitrary shell execution is disabled, and tool schemas reject oversized or unsafe parameters. See [docs/integrations.md](docs/integrations.md) for client configuration examples.

---

## GitHub Actions Integration

Add `.github/workflows/dependency-gate.yml` to verify every pull request diff without executing untrusted PR code:

```yaml
name: Dependency Gate
on:
  pull_request:

permissions:
  contents: read

jobs:
  dependency-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0

      - name: Depveridian Supply Chain Gate
        uses: jeromeprince777/depveridian@v0.1.0
        with:
          mode: diff
          target: "."
          base-ref: origin/${{ github.base_ref }}
          head-ref: HEAD
          policy: depveridian.example.yaml
          format: markdown
```

See [action.yml](action.yml) and [depveridian.example.yaml](depveridian.example.yaml) for full configuration inputs, private package allowlists, expiring exceptions, and license rules.

---

## CLI Reference

| Command | Purpose |
|---|---|
| `depveridian verify <name> --ecosystem pypi\|npm [--version VER]` | Verify single package existence, similarity, advisories, and metadata |
| `depveridian scan <target> [--format terminal\|json\|markdown\|html\|sarif]` | Read-only manifest, lockfile, and optional `--scan-imports` verification |
| `depveridian diff --base main --head HEAD` | Compare Git revisions cleanly using read-only `git show` |
| `depveridian gate <target> --policy depveridian.yaml` | Enforce policy gate thresholds and expiring exceptions |
| `depveridian report <target> --format html --output report.html` | Emit Terminal, JSON, Markdown, escaped HTML, or SARIF 2.1.0 reports |
| `depveridian sbom <target> --output sbom.json` | Generate CycloneDX 1.5 JSON Software Bill of Materials |
| `depveridian explain <FINDING_ID> [--report report.json]` | Explain finding categories, evidence, or look up findings inside a saved JSON report |
| `depveridian demo` | Run deterministic offline demonstration with zero credentials |
| `depveridian mcp [--workspace .]` | Launch read-only stdio MCP server for AI coding agents |
| `depveridian cache status\|clear` | Inspect or clear the local SQLite metadata & advisory cache |

### Standard Exit Codes

- `0`: Policy passed.
- `1`: Policy violation (`FAIL`).
- `2`: Inconclusive verification (for example, `REGISTRY_UNAVAILABLE` or `RATE_LIMITED` under strict gate rules).
- `3`: Invalid input or policy configuration error.
- `4`: Operational failure.

---

## Deterministic Benchmark Methodology

Depveridian ships a reproducible fixture benchmark harness ([`src/depveridian/benchmark.py`](src/depveridian/benchmark.py)) tested via [`tests/benchmarks/test_benchmark_suite.py`](tests/benchmarks/test_benchmark_suite.py) using HTTPX `MockTransport` against synthetic ground-truth cases (valid packages, nonexistent packages, typosquats, vulnerable releases, private allowlisted names, and registry `503` outages).

Run locally with:

```bash
uv run python -m depveridian.benchmark
```

Measured run on Python 3.13 / Windows 11 (`MockTransport`, synthetic 6-case fixture suite — not live internet latency or real-world malware detection accuracy):

| Metric | Observed Fixture Value |
|---|---|
| Ground-truth cases evaluated | `6` |
| Classification accuracy | `1.00` |
| False-positive rate / False-negative rate | `0.00` / `0.00` |
| Cold scan duration vs warm SQLite cache duration | `47.28 ms` -> `9.39 ms` |
| HTTP requests (cold vs warm cache) | `7` -> `1` |
| Peak traced heap allocation (`tracemalloc`) | `242.08 KiB` |

---

## Security and Privacy

- **Zero target code execution:** Parsers and Git diff engines never invoke package installers (`pip`, `uv`, `npm`) or run target scripts.
- **No telemetry by default:** Public verification sends only package names/ecosystems (or exact versions for OSV) to configured public registries; private names configured under `allowlists` / `private_packages` can be kept off public endpoints.
- **Defense-in-depth protections:** Strict SSRF host allowlisting, workspace path/symlink containment, `yaml.safe_load`, parameterized SQLite queries, bounded HTTP response sizes and timeouts, Git ref validation, and HTML escaping of untrusted package metadata.
- **Known Limitations:** Package existence and zero matching OSV advisories do not guarantee a package is benign or free of zero-day malware. Depveridian is a defense-in-depth verification gate, not a standalone malware sandbox.

Read the full [Threat Model](docs/threat-model.md), [Risk Methodology](docs/risk-methodology.md), and [Security Policy](SECURITY.md).

---

## Supported Ecosystems & Roadmap

- **Available in v0.1.0:** PyPI (`requirements*.txt`, `pyproject.toml`, `uv.lock`) and npm (`package.json`, `package-lock.json`).
- **Planned (P2):** Rust (`crates.io`), Go modules, Maven, NuGet, RubyGems, `pnpm-lock.yaml`, `yarn.lock`, `poetry.lock`, and package provenance attestations. See [ROADMAP.md](ROADMAP.md).

---

## Contributing & License

Contributions are welcome under the rules in [CONTRIBUTING.md](CONTRIBUTING.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and [AGENTS.md](AGENTS.md).

Licensed under the [MIT License](LICENSE).
