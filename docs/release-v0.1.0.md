# Depveridian v0.1.0 Release Preparation Notes

**Release Name:** Depveridian v0.1.0  
**Target Tag:** `v0.1.0`  
**License:** MIT

## Expected Build Artifacts

```text
dist/depveridian-0.1.0-py3-none-any.whl
dist/depveridian-0.1.0.tar.gz
dist/SHA256SUMS.txt
```

## Highlights in v0.1.0

1. **Pre-Install Registry Verification (`PyPI` & `npm`)**: Explicitly distinguishes `EXISTS`, `NOT_FOUND`, `VERSION_NOT_FOUND`, `PRIVATE_OR_UNVERIFIED`, `REGISTRY_UNAVAILABLE`, and `RATE_LIMITED`.
2. **Read-Only Manifest, Lockfile, and Python AST Parsing**: Parses `requirements*.txt`, `pyproject.toml`, `uv.lock`, `package.json`, and `package-lock.json` without executing target code or package managers.
3. **AI Coding Agent & CI Security Gates**: Exposes 8 read-only stdio MCP tools (`depveridian mcp`) alongside a reusable GitHub Action (`action.yml`) and pre-commit hooks.
4. **OSV Intelligence, Typosquatting & SPDX Compliance**: Batch OSV advisory lookups, RapidFuzz similarity warnings, SPDX compound license evaluation, and SQLite TTL caching.
5. **Enterprise & Audit Outputs**: Rich terminal UI, JSON, Markdown, escaped standalone HTML, SARIF 2.1.0, CycloneDX 1.5 JSON SBOMs, and deterministic offline `depveridian demo`.

## Pre-Publication Maintainer Checklist

- [ ] Review and merge Release Preparation PR (#20).
- [ ] Configure PyPI Trusted Publisher (`jeromeprince777/depveridian`, workflow `release.yml`, environment `pypi`) if publishing to PyPI.
- [ ] Approve and push git tag `v0.1.0` from synchronized `main` (`git tag -s v0.1.0 -m "Depveridian v0.1.0" && git push origin v0.1.0`).
