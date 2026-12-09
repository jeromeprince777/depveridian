# Third-Party Notices

Depveridian itself is licensed under the MIT License (`LICENSE`). It uses the following runtime Python packages and public supply-chain data standards/services.

## Direct Runtime Dependencies

| Package | Version Verified | Declared License |
|---|---|---|
| `httpx` | `0.29.0` | `BSD-3-Clause` |
| `mcp` | `2.3.0` | `MIT` |
| `packageurl-python` | `0.17.6` | `MIT` |
| `packaging` | `26.4` | `Apache-2.0 OR BSD-2-Clause` |
| `pydantic` | `2.14.4` | `MIT` |
| `pyyaml` | `6.0.4` | `MIT` |
| `rapidfuzz` | `3.14.7` | `MIT` |
| `rich` | `15.0.0` | `MIT` |
| `typer` | `0.29.3` | `MIT` |

See `uv.lock` for the complete pinned transitive dependency graph and upstream hashes.

## Bundled Reference Datasets & External Intelligence Services

- `src/depveridian/data/reference_packages.json`: Internally curated synthetic/reference package dataset for defensive similarity matching (documented in `docs/reference-datasets.md`).
- **PyPI JSON & Simple Index API** (`pypi.org`): Queried read-only during public Python verification.
- **npm Registry API** (`registry.npmjs.org`): Queried read-only during public npm verification.
- **OSV API** (`api.osv.dev`): Open Source Vulnerabilities database (CC-BY 4.0 ecosystem vulnerability records).
- **SPDX License Expressions**: Follows the Linux Foundation SPDX specification for expression normalization.
