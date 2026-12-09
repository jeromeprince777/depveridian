"""Curated, versioned package reference datasets shipped with Depveridian."""

from __future__ import annotations

import json
from importlib.resources import files
from typing import Any

from depveridian.schemas import Ecosystem


def load_reference_packages(ecosystem: Ecosystem) -> tuple[str, list[str]]:
    """Load the versioned reference package list for an ecosystem."""
    raw = files("depveridian.data").joinpath("reference_packages.json").read_text(encoding="utf-8")
    payload: dict[str, Any] = json.loads(raw)
    dataset_version = str(payload.get("dataset_version", "unknown"))
    entries = payload.get(ecosystem.value, [])
    return dataset_version, [str(item) for item in entries if isinstance(item, str)]
