# Depveridian Threat Model

## 1. Scope and Trust Boundaries

Depveridian inspects untrusted inputs—third-party dependency manifests, lockfiles, Git revisions, public registry responses, OSV advisories, and AI agent tool arguments—and produces security assessments for developers, CI pipelines, and coding agents.

```text
[Untrusted Repo / Manifests / AI Inputs] ---> (Parser / Input Validation Boundary) ---> [Depveridian Core]
[Public Registries / OSV API]            ---> (Allowlisted HTTPS + Size/Timeout Boundary) ---> [Depveridian Core]
[Trusted Local Policy / Workspace Root]  ---> (Path Containment & Safe YAML Boundary) ---> [Policy / MCP Output]
```

## 2. Threat Matrix and Mitigations

| Threat | Vector / Impact | Mitigation in Depveridian |
|---|---|---|
| **1. Malicious package metadata** | Crafted descriptions, licenses, or repo URLs containing XSS (`<script>`), terminal escape sequences, or misleading claims | Escape all untrusted metadata in HTML reports; strip/sanitize ANSI/control characters in terminal output; never evaluate metadata as code |
| **2. Hallucinated package identities** | AI coding agents propose nonexistent packages vulnerable to slopsquatting | Verify existence and version before install; distinguish `NOT_FOUND`, `PRIVATE_OR_UNVERIFIED`, and network failures explicitly |
| **3. Registry impersonation / SSRF** | Arbitrary URLs in manifests, configs, or tool arguments forcing requests to internal metadata endpoints (`169.254.169.254`, `localhost`) | Allowlist trusted registry hosts by default; reject arbitrary URLs, private IP literals, and non-HTTPS schemes unless explicitly configured as an approved private registry |
| **4. Dependency confusion** | Internal/private package names resolved from public registries if unconfigured or hijacked | Support configured private package patterns/scopes; flag unverified private-looking names and unexpected registry sources separately |
| **5. Typosquatting** | Attacker registers lookalike package names (transposition, omission, homoglyphs) | Run RapidFuzz + separator/homoglyph similarity checks against curated reference datasets as advisory/configurable warnings |
| **6. Stale vulnerability information** | Cached advisories miss newly disclosed CVEs or newly yanked/malicious releases | Store explicit `fetched_at` and `expires_at` timestamps in SQLite; mark expired offline entries as `is_stale=true` and warn loudly |
| **7. Untrusted repository contents** | Malicious `setup.py`, `package.json` `postinstall`, symlinks, or path traversal (`../../etc/passwd`) | Strictly read-only parsing (`tomllib`, `json`, `packaging`); never run `pip`/`npm`/hooks; enforce `Path.resolve()` containment inside workspace root |
| **8. Compromised CI workflows / PR tampering** | Untrusted PR modifies `depveridian.yaml` to disable rules, or abuses privileged CI tokens | Evaluate PRs with minimal `contents: read` permissions, pinned action SHAs, and baseline policy comparison that flags candidate policy weakenings |
| **9. Malicious MCP inputs** | Prompt-injected agent passes shell metacharacters, traversal paths, or oversized payloads to MCP tools | Strict Pydantic input validation, no shell execution, workspace root path confinement, bounded inputs, read-only default mode |
| **10. Sensitive dependency inventories** | Leaking proprietary internal package names to public registries or external report services | Support `redact_private_package_names` and private package patterns; never transmit source code or private inventories to external third-party SaaS |

## 3. Mandatory Security Invariants

- **Never execute** target code, package managers, or setup scripts.
- **Never use** `yaml.load` (always `yaml.safe_load`), `eval`/`exec`, or `shell=True`.
- **Never silently treat** network errors, timeouts, or rate limits as proof that a package does not exist (`NOT_FOUND`).
- **Never expose** credentials or tokens in logs, JSON reports, HTML, SARIF, or MCP tool responses.

## 4. Remaining Limitations

Depveridian is a **defense-in-depth verification layer**, not a guarantee against software supply chain compromise:
- Existence on PyPI or npm does not prove a package is benign (account takeover or malicious code inside an existing package requires runtime/code-level behavioral inspection).
- Unresolved version ranges in `requirements.txt` or `package.json` cannot produce complete version-exact vulnerability results without a lockfile.
- Typosquatting similarity is a heuristic signal and cannot prove malicious intent on its own.
- License metadata in package manifests is informational and does not constitute legal advice.
