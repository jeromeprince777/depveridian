# Curated Reference Datasets

Depveridian ships a curated, versioned reference dataset of established open-source packages at `src/depveridian/data/reference_packages.json` to power explainable typosquatting similarity checks offline without external APIs.

## Source, License, and Boundaries

- **Content:** Publicly established PyPI and npm package identifiers widely used across Python and JavaScript/TypeScript ecosystems.
- **License:** Distributed under the repository's MIT License as a curated identifier catalog.
- **Safety Policy:** Depveridian **never** generates, stores, or publishes catalogs of unregistered/squattable package names. Only established real package identifiers (or synthetic test fixtures in unit tests) are used.

## Versioning and Update Process

1. Update `dataset_version` (`YYYY.MM.NN`) in `src/depveridian/data/reference_packages.json`.
2. Verify every added package name exists as an established legitimate package in the corresponding public registry and matches ecosystem normalization rules.
3. Run `uv run pytest tests/unit/test_similarity.py` to confirm zero regressions in false-positive benchmarks.
