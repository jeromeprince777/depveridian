"""Explainable package-name similarity and typosquatting heuristic engine."""

from __future__ import annotations

import unicodedata
from collections.abc import Iterable

from rapidfuzz import fuzz
from rapidfuzz.distance import DamerauLevenshtein

from depveridian.data import load_reference_packages
from depveridian.schemas import ConfidenceLevel, Ecosystem, SimilarityMatch

# Common Cyrillic/Greek/Unicode confusables mapped to ASCII lookalikes for detection.
_HOMOGLYPH_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic small a
        "\u0435": "e",  # Cyrillic small ie
        "\u043e": "o",  # Cyrillic small o
        "\u0440": "p",  # Cyrillic small er
        "\u0441": "c",  # Cyrillic small es
        "\u0443": "y",  # Cyrillic small u
        "\u0445": "x",  # Cyrillic small ha
        "\u0456": "i",  # Cyrillic small byelorussian-ukrainian i
        "\u04cf": "l",  # Cyrillic small palochka
        "\u0410": "a",  # Cyrillic capital A
        "\u0412": "b",  # Cyrillic capital Ve
        "\u0415": "e",  # Cyrillic capital Ie
        "\u041a": "k",  # Cyrillic capital Ka
        "\u041c": "m",  # Cyrillic capital Em
        "\u041d": "h",  # Cyrillic capital En
        "\u041e": "o",  # Cyrillic capital O
        "\u0420": "p",  # Cyrillic capital Er
        "\u0421": "c",  # Cyrillic capital Es
        "\u0422": "t",  # Cyrillic capital Te
        "\u0425": "x",  # Cyrillic capital Ha
    }
)


class SimilarityEngine:
    """Detect confusable package names against a curated reference dataset."""

    def __init__(
        self,
        *,
        similarity_threshold: float = 0.85,
        custom_references: dict[Ecosystem, Iterable[str]] | None = None,
    ) -> None:
        if not 0.5 <= similarity_threshold <= 1.0:
            raise ValueError("similarity_threshold must be between 0.5 and 1.0")
        self._threshold = similarity_threshold
        self._datasets: dict[Ecosystem, tuple[str, list[str]]] = {}
        if custom_references is not None:
            for eco, names in custom_references.items():
                self._datasets[eco] = ("custom", list(names))

    def inspect(
        self,
        package_name: str,
        ecosystem: Ecosystem,
        *,
        max_matches: int = 3,
    ) -> list[SimilarityMatch]:
        """Return explainable similarity matches for a candidate package name."""
        dataset_version, references = self._get_references(ecosystem)
        candidate = package_name.strip().lower()
        if not candidate:
            return []

        has_non_ascii = any(ord(ch) > 127 for ch in candidate)
        deconfused = _fold_homoglyphs(candidate)
        canonical_candidate = _canonical_compare_form(deconfused, ecosystem)

        # If ASCII canonical form exactly matches an established package without homoglyphs,
        # it is not a typosquat.
        canonical_refs = {_canonical_compare_form(ref, ecosystem): ref for ref in references}
        if not has_non_ascii and canonical_candidate in canonical_refs:
            return []

        matches: list[SimilarityMatch] = []
        for ref in references:
            ref_lower = ref.lower()
            ref_canon = _canonical_compare_form(ref_lower, ecosystem)

            # Homoglyph match (e.g. Cyrillic character masquerading as ASCII)
            if has_non_ascii and canonical_candidate == ref_canon:
                matches.append(
                    SimilarityMatch(
                        inspected_package=package_name,
                        target_package=ref,
                        ecosystem=ecosystem,
                        similarity_score=0.99,
                        matching_method="unicode_homoglyph",
                        supporting_metadata={
                            "dataset_version": dataset_version,
                            "deconfused_name": deconfused,
                            "non_ascii_characters": True,
                        },
                        confidence=ConfidenceLevel.HIGH,
                        recommended_action=(
                            f"Inspect non-ASCII characters in '{package_name}'; it closely "
                            f"resembles established {ecosystem.value} package '{ref}'."
                        ),
                    )
                )
                continue

            # Separator confusion (e.g. 'python_dotenv' vs 'python-dotenv' on npm where '-' != '_')
            if (
                ecosystem is Ecosystem.NPM
                and _strip_separators(deconfused) == _strip_separators(ref_lower)
                and deconfused != ref_lower
            ):
                matches.append(
                    SimilarityMatch(
                        inspected_package=package_name,
                        target_package=ref,
                        ecosystem=ecosystem,
                        similarity_score=0.96,
                        matching_method="separator_confusion",
                        supporting_metadata={
                            "dataset_version": dataset_version,
                            "edit_distance": DamerauLevenshtein.distance(deconfused, ref_lower),
                        },
                        confidence=ConfidenceLevel.MEDIUM,
                        recommended_action=(
                            f"Verify separator spelling of '{package_name}' against "
                            f"established npm package '{ref}'."
                        ),
                    )
                )
                continue

            # Skip fuzzy matching for very short names (< 4 chars) to avoid false positives.
            if len(canonical_candidate) < 4 or len(ref_canon) < 4:
                continue

            dl_dist = DamerauLevenshtein.distance(canonical_candidate, ref_canon)
            dl_sim = DamerauLevenshtein.normalized_similarity(canonical_candidate, ref_canon)
            fuzz_sim = fuzz.ratio(canonical_candidate, ref_canon) / 100.0
            score = round(max(dl_sim, fuzz_sim), 4)

            is_single_edit_popular = dl_dist == 1 and len(ref_canon) >= 6
            if score < self._threshold and not is_single_edit_popular:
                continue

            method = _classify_edit_pattern(canonical_candidate, ref_canon, dl_dist)
            confidence = (
                ConfidenceLevel.HIGH
                if dl_dist == 1 and len(ref_canon) >= 6
                else ConfidenceLevel.MEDIUM
            )
            matches.append(
                SimilarityMatch(
                    inspected_package=package_name,
                    target_package=ref,
                    ecosystem=ecosystem,
                    similarity_score=score,
                    matching_method=method,
                    supporting_metadata={
                        "dataset_version": dataset_version,
                        "damerau_levenshtein_distance": dl_dist,
                        "fuzz_ratio": round(fuzz_sim, 4),
                    },
                    confidence=confidence,
                    recommended_action=(
                        f"Verify that '{package_name}' is intentional and not a typo of "
                        f"established {ecosystem.value} package '{ref}'."
                    ),
                )
            )

        matches.sort(key=lambda m: m.similarity_score, reverse=True)
        return matches[:max_matches]

    def _get_references(self, ecosystem: Ecosystem) -> tuple[str, list[str]]:
        if ecosystem not in self._datasets:
            self._datasets[ecosystem] = load_reference_packages(ecosystem)
        return self._datasets[ecosystem]


def _fold_homoglyphs(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    return normalized.translate(_HOMOGLYPH_MAP)


def _canonical_compare_form(name: str, ecosystem: Ecosystem) -> str:
    if ecosystem is Ecosystem.PYPI:
        return name.replace("_", "-").replace(".", "-")
    return name


def _strip_separators(name: str) -> str:
    return name.replace("-", "").replace("_", "").replace(".", "")


def _classify_edit_pattern(candidate: str, reference: str, dl_dist: int) -> str:
    if dl_dist == 1:
        if len(candidate) == len(reference):
            diffs = [
                (i, a, b)
                for i, (a, b) in enumerate(zip(candidate, reference, strict=True))
                if a != b
            ]
            if (
                len(diffs) == 2
                and diffs[1][0] == diffs[0][0] + 1
                and diffs[0][1] == diffs[1][2]
                and diffs[0][2] == diffs[1][1]
            ):
                return "transposition"
            return "character_substitution"
        if len(candidate) < len(reference):
            return "missing_character"
        if _has_repeated_char_insertion(candidate, reference):
            return "repeated_character"
        return "inserted_character"
    return "fuzzy_similarity"


def _has_repeated_char_insertion(longer: str, shorter: str) -> bool:
    for idx in range(len(longer)):
        if longer[:idx] + longer[idx + 1 :] == shorter and (
            (idx > 0 and longer[idx] == longer[idx - 1])
            or (idx + 1 < len(longer) and longer[idx] == longer[idx + 1])
        ):
            return True
    return False
