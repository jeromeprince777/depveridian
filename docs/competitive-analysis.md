# Competitive Analysis and Differentiation

This document compares **Depveridian** against established software supply chain security tools and emerging AI-hallucination / slopsquatting checkers to validate our positioning and avoid reinventing existing vulnerability databases.

## 1. Landscape Summary

| Tool | Primary Focus | Strengths | Key Limitations | Relationship to Depveridian |
|---|---|---|---|---|
| **Socket (Socket.dev)** | Behavioral supply-chain analysis, malware & typosquatting detection | Inspects package code behaviors (network, shell, install hooks); Socket Firewall blocks risky installs | Core behavioral intelligence is cloud/API-backed; freemium/commercial model | Complementary runtime/code-behavior scanner; Depveridian runs 100% locally without paid APIs or cloud accounts |
| **Snyk** | Commercial AppSec / SCA platform | Broad CVE curation, reachability, EPSS prioritization, PR auto-fixes, IDE/CI ecosystem | Commercial platform requiring accounts/tokens; not focused on pre-install AI hallucination or zero-cost local MCP checks | Enterprise AppSec vs Depveridian's open-source pre-install verification & AI agent workflow |
| **OSV-Scanner** | Open-source vulnerability matching via OSV | Authoritative, fast, cross-ecosystem matching against OSV; Apache-2.0 | Post-resolution CVE matching only; does not verify nonexistent packages, typosquatting, or AI-proposed install commands | Depveridian directly integrates the OSV API rather than building a competing vulnerability DB |
| **Dependabot** | Automated dependency update PRs (GitHub) | Zero-config security updates via GitHub Advisory DB; native GitHub integration | Coarse monorepo/grouping control; GitHub/Azure DevOps only; reactive PR bot rather than pre-install verification | Update automation; Depveridian gates incoming changes and AI-suggested packages |
| **Renovate** | Configurable dependency update bot | 90+ managers, regex managers, strong grouping, Dependency Dashboard, multi-platform | Complex `renovate.json` tuning; relies on external feeds for vulnerabilities; not a pre-install verifier | Update automation; pairs well with Depveridian's PR diff gate |
| **pip-audit** | Python vulnerability CLI scanner (PyPA) | Lightweight, PyPA-maintained, checks Python environments/lockfiles against PyPI/OSV | Python-only; scans known vulnerabilities, not JS/TS, typosquatting, missing packages, or MCP agent checks | Single-ecosystem vulnerability audit; Depveridian covers Python + JS/TS + pre-install verification |
| **npm audit** | Built-in npm vulnerability audit | Zero-install for Node users; checks resolved trees against npm advisories | npm-only; noisy severity triage; does not detect AI hallucinated names or cross-revision manifest/lockfile drift | Ecosystem audit; Depveridian adds pre-install verification, diff intelligence, and policy gates |
| **Slopcheck / Slopsquat Guard** | AI package hallucination detection | Fast CLI/hook check for phantom packages suggested by LLMs | Narrowly scoped to existence checks or single-ecosystem/markdown scripts; limited lockfile diffing, policy engines, or unified reporting | Validates the slopsquatting threat; Depveridian unifies existence checks with lockfile diffs, OSV, similarity, policies, and MCP |
| **Package Reality Check** | Quick registry reality check (web/Forge) | Classifies phantom vs young/low-download vs established packages for npm/PyPI | Interactive/web-centric; lacks Git revision diffing, YAML policy gates, SARIF/CycloneDX, and stdio MCP integration | Similar pre-install classification intuition; Depveridian brings it into CLI, CI, and MCP |
| **OpenSSF Scorecard** | Upstream repository security posture | Measures maintainer security hygiene (branch protection, CI, signed releases, 0–10 score) | Evaluates upstream repo health rather than pre-install existence, typosquatting, or PR dependency diffs | Optional P1/P2 enrichment signal rather than core replacement |

## 2. Validated Differentiators for Depveridian

Depveridian is **not** another generic CVE scanner and **not** a proprietary vulnerability database. Its value lies in unifying eight capabilities into a zero-cloud, open-source toolkit:

1. **Pre-Install Package & Version Verification:** Validates package existence, exact version availability, deprecation/yanked status, and non-registry source classification *before* `pip install` or `npm install` runs—without executing setup scripts or downloading package archives.
2. **AI-Generated Dependency Validation (Without Overclaiming):** Inspects proposed package names, install commands, manifests, and optional Python AST imports (filtering stdlib and local modules) while clearly distinguishing private dependencies, typos, and potential LLM hallucinations.
3. **Evidence-Backed, Explainable Risk Signals:** Separates confirmed findings (OSV advisories, missing versions), policy violations, heuristic warnings (typosquatting similarity, newly published/yanked metadata), missing information, and network/operational failures.
4. **Git-Aware Dependency Change Intelligence:** Compares baseline and candidate Git revisions using read-only Git inspection to separate pre-existing issues from newly introduced dependencies, transitive expansions, vulnerabilities, and un-synced manifest/lockfile edits.
5. **Agent-Native Read-Only MCP Integration:** Exposes narrowly scoped verification, metadata, vulnerability, diff, and policy tools over stdio MCP with workspace path confinement and zero shell execution.
6. **Configurable YAML Security Gates:** Supports ecosystem rules, registry allowlists, expiring documented exceptions, new-findings-only mode, and PR policy-tampering detection.
7. **Standards-Based Intelligence & Reporting:** Reuses PyPI JSON/Index, npm Registry, OSV API, PURL, SPDX, SARIF 2.1.0, and CycloneDX.
8. **Local-First & Zero Paid APIs:** Runs offline against deterministic fixtures or cached SQLite metadata without paid APIs, external LLMs, or mandatory cloud backends.
