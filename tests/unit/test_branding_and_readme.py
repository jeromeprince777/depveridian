"""SVG safety and README local-asset link integrity checks."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
_UNSAFE_EVENT_ATTR_RE = re.compile(r"\bon[a-z]+\s*=", re.IGNORECASE)
_MD_PATH_RE = re.compile(r"(?:!\[[^\]]*\]|\[[^\]]+\])\(([^)#\s]+)")
_IMG_SRC_RE = re.compile(r"""(?:src|srcset)=["']([^"'\s]+)""", re.IGNORECASE)


def test_svg_assets_are_valid_and_safe() -> None:
    svg_files = sorted((_REPO_ROOT / "assets").rglob("*.svg"))
    assert len(svg_files) >= 8

    for svg_path in svg_files:
        text = svg_path.read_text(encoding="utf-8")
        assert "<script" not in text.lower(), f"Unsafe <script> in {svg_path}"
        assert not _UNSAFE_EVENT_ATTR_RE.search(text), f"Unsafe inline handler in {svg_path}"
        assert "javascript:" not in text.lower(), f"Unsafe javascript URI in {svg_path}"
        assert "<foreignobject" not in text.lower(), f"Avoid foreignObject in {svg_path}"

        # Allow standard SVG/XLink namespace URLs only (ignore XML attribution comments).
        without_comments = re.sub(r"<!--.*?-->", "", text, flags=re.DOTALL)
        for match in re.findall(r"https?://[^\s\"'<>]+", without_comments, flags=re.IGNORECASE):
            assert match.startswith(
                (
                    "http://www.w3.org/2000/svg",
                    "https://www.w3.org/2000/svg",
                    "http://www.w3.org/1999/xlink",
                )
            ), f"Unexpected external URL {match!r} in {svg_path}"

        assert "<!doctype" not in text.lower(), f"Disallowed DOCTYPE in {svg_path}"
        assert "<!entity" not in text.lower(), f"Disallowed ENTITY in {svg_path}"

        # Safe: local repo SVG with DOCTYPE/ENTITY explicitly rejected above.
        root = ET.fromstring(text)  # noqa: S314
        assert root.tag.endswith("svg")


def test_readme_relative_links_and_assets_exist() -> None:
    readme = (_REPO_ROOT / "README.md").read_text(encoding="utf-8")
    assert "Depveridian" in readme

    candidates = set(_MD_PATH_RE.findall(readme)) | set(_IMG_SRC_RE.findall(readme))
    for target in sorted(candidates):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        resolved = (_REPO_ROOT / target).resolve()
        assert resolved.is_relative_to(_REPO_ROOT.resolve()), f"Escaping link {target}"
        assert resolved.exists(), f"Missing target referenced in README.md: {target}"
