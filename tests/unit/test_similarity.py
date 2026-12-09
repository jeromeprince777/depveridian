"""Unit tests for explainable typosquatting and package similarity detection."""

from __future__ import annotations

import pytest

from depveridian.analysis import SimilarityEngine
from depveridian.data import load_reference_packages
from depveridian.schemas import ConfidenceLevel, Ecosystem


def test_reference_dataset_loads_for_both_ecosystems() -> None:
    pypi_ver, pypi_pkgs = load_reference_packages(Ecosystem.PYPI)
    npm_ver, npm_pkgs = load_reference_packages(Ecosystem.NPM)
    assert pypi_ver == npm_ver
    assert "requests" in pypi_pkgs
    assert "express" in npm_pkgs
    assert "@types/node" in npm_pkgs


@pytest.mark.parametrize(
    ("candidate", "ecosystem", "expected_target", "expected_method"),
    [
        ("reqeusts", Ecosystem.PYPI, "requests", "transposition"),
        ("requsts", Ecosystem.PYPI, "requests", "missing_character"),
        ("requestss", Ecosystem.PYPI, "requests", "repeated_character"),
        ("requ3sts", Ecosystem.PYPI, "requests", "character_substitution"),
        ("expresss", Ecosystem.NPM, "express", "repeated_character"),
        ("socket_io", Ecosystem.NPM, "socket.io", "separator_confusion"),
        ("r\u0435quests", Ecosystem.PYPI, "requests", "unicode_homoglyph"),  # Cyrillic small ie
    ],
)
def test_similarity_engine_detects_typosquat_patterns(
    candidate: str,
    ecosystem: Ecosystem,
    expected_target: str,
    expected_method: str,
) -> None:
    engine = SimilarityEngine(similarity_threshold=0.85)
    matches = engine.inspect(candidate, ecosystem)
    assert matches, f"Expected similarity match for {candidate}"
    top = matches[0]
    assert top.target_package == expected_target
    assert top.matching_method == expected_method
    assert top.similarity_score >= 0.85
    assert top.confidence in {ConfidenceLevel.HIGH, ConfidenceLevel.MEDIUM}


def test_exact_established_packages_and_legitimate_short_names_no_false_positives() -> None:
    engine = SimilarityEngine(similarity_threshold=0.90)
    assert engine.inspect("requests", Ecosystem.PYPI) == []
    assert engine.inspect("PyYAML", Ecosystem.PYPI) == []
    assert engine.inspect("express", Ecosystem.NPM) == []
    # Short legitimate packages should not emit noisy fuzzy warnings
    assert engine.inspect("six", Ecosystem.PYPI) == []
    assert engine.inspect("pg", Ecosystem.NPM) == []
    assert engine.inspect("ws", Ecosystem.NPM) == []
    # Distinct legitimate package name
    assert engine.inspect("my-unique-internal-service-2026", Ecosystem.PYPI) == []


def test_similarity_engine_threshold_validation() -> None:
    with pytest.raises(ValueError):
        SimilarityEngine(similarity_threshold=0.2)
