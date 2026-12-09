# Depveridian Architecture

## 1. Design Principles

1. **Read-Only by Default:** Depveridian never executes package installation commands, `setup.py` / `postinstall` hooks, or untrusted repository scripts during scanning, diffing, or MCP execution.
2. **Zero Mandatory Cloud or Paid APIs:** Core functionality works directly against public registry/OSV APIs and locally cached/fixture data.
3. **Strict Evidence Separation:** Registry existence, vulnerability advisories, heuristic similarity/risk signals, policy decisions, and operational errors are modeled separately and never conflated.
4. **Deterministic & Provenance-First:** Every finding carries a schema version, source provenance, affected file/line where known, timestamp, and explicit limitations.

## 2. Layered System Architecture

```mermaid
flowchart TD
    CLI["CLI (Typer + Rich)"] --> Engine["Analysis & Policy Orchestrator"]
    MCP["Read-Only MCP Server (stdio)"] --> Engine
    Action["GitHub Action Gate"] --> CLI

    Engine --> Parsers["Manifest & Lockfile Parsers<br/>(requirements, pyproject, uv.lock, package.json, package-lock)"]
    Engine --> GitDiff["Read-Only Git Diff Engine"]
    Engine --> Verifier["Verification & AST Import Analyzer"]
    Engine --> Similarity["Typosquat Similarity Engine (RapidFuzz)"]
    Engine --> Policy["YAML Security Policy Engine"]

    Verifier --> Cache["SQLite Metadata & Advisory Cache"]
    Cache --> Registries["Registry Adapters (PyPI, npm)<br/>via Bounded Async HTTPX"]
    Engine --> OSV["OSV Batch Vulnerability Client"]
    Engine --> Licenses["SPDX License Analyzer"]

    Engine --> Reporters["Reporters<br/>(Terminal, JSON, Markdown, HTML, SARIF, CycloneDX)"]
```

## 3. Core Package Structure (`src/depveridian/`)

- `schemas/`: Versioned Pydantic v2 models (`PackageIdentity`, `DependencyRecord`, `RegistryMetadata`, `VulnerabilityAdvisory`, `SecurityFinding`, `ScanReport`).
- `registries/`: Bounded, SSRF-protected async HTTPX client and extensible `RegistryAdapter` implementations for PyPI and npm.
- `parsers/`: Non-executing parsers preserving raw declaration, normalized identity, constraints, resolved versions, direct/transitive flags, dependency groups, platform markers, and source classification (registry, Git, path, workspace, URL, editable).
- `analysis/`:
  - `verification.py`: Existence, version, private-package pattern, and install-command verification.
  - `imports.py`: Read-only Python AST import inspection excluding stdlib and local modules.
  - `similarity.py`: Explainable typosquatting similarity checks against curated reference datasets.
  - `risk.py`: Multi-signal interpretable risk evaluator.
  - `dependency_diff.py`: Read-only Git revision inventory comparison.
- `intelligence/`:
  - `osv.py`: OSV batch/single advisory client and alias/withdrawn normalizer.
  - `licenses.py`: SPDX expression normalization and compliance evaluation.
- `policies/`: Safe YAML loader (`yaml.safe_load`), exception/expiry evaluator, policy-tampering detector, and exit-code mapper.
- `cache/`: SQLite metadata/advisory cache with explicit TTL and stale-data indicators.
- `reporters/`: Terminal (Rich), JSON, Markdown PR summary, standalone escaped HTML, SARIF 2.1.0, and CycloneDX SBOM emitters.
- `cli.py` & `mcp_server.py`: Thin interface adapters exposing identical structured findings.

## 4. Standardized Exit Codes

| Exit Code | Meaning |
|---|---|
| `0` | Security policy passed |
| `1` | Policy violation detected |
| `2` | Inconclusive verification (e.g., registry unavailable, rate-limited, unresolved versions under strict policy) |
| `3` | Invalid input, malformed manifest, or invalid policy configuration |
| `4` | Unexpected operational failure |
