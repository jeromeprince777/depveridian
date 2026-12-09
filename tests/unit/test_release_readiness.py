"""Release workflow, Dockerfile, changelog, and third-party notice checks."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import yaml

_REPO_ROOT = Path(__file__).resolve().parents[2]
_SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")


def test_release_workflow_uses_oidc_and_pinned_actions() -> None:
    workflow_path = _REPO_ROOT / ".github" / "workflows" / "release.yml"
    data = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)

    # PyYAML parses top-level `on:` key cleanly or as boolean True if unquoted.
    triggers = data.get("on") or data.get(True)
    assert isinstance(triggers, dict)
    assert "pull_request" not in triggers
    assert "push" in triggers and "workflow_dispatch" in triggers

    assert data.get("permissions", {}).get("contents") == "read"

    jobs = data["jobs"]
    publish_job = jobs["publish-pypi"]
    assert publish_job["permissions"]["id-token"] == "write"
    assert publish_job["environment"]["name"] == "pypi"

    for job in jobs.values():
        for step in job.get("steps", []):
            uses = step.get("uses")
            if uses:
                assert _SHA_PIN_RE.match(uses), f"Action reference not SHA-pinned: {uses!r}"


def test_dockerfile_runs_non_root_with_depveridian_entrypoint() -> None:
    dockerfile = (_REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "USER depveridian" in dockerfile
    assert 'ENTRYPOINT ["depveridian"]' in dockerfile
    assert "--privileged" not in dockerfile


def test_third_party_notices_and_changelog_cover_v010() -> None:
    pyproject = tomllib.loads((_REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    notices = (_REPO_ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    changelog = (_REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    release_doc = (_REPO_ROOT / "docs" / "release-v0.1.0.md").read_text(encoding="utf-8")

    for req in pyproject["project"]["dependencies"]:
        pkg_name = re.split(r"[<>=!~;\s\[]", req, maxsplit=1)[0]
        assert pkg_name in notices, f"{pkg_name} missing from THIRD_PARTY_NOTICES.md"

    assert "## [0.1.0]" in changelog
    assert "depveridian-0.1.0-py3-none-any.whl" in release_doc
    assert "depveridian-0.1.0.tar.gz" in release_doc
