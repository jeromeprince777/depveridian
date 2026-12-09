"""Validation tests for reusable GitHub Action and dependency gate workflow."""

from __future__ import annotations

from pathlib import Path

import yaml

from depveridian.policies import load_policy_file
from depveridian.schemas import SeverityLevel

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_example_policy_file_loads_cleanly() -> None:
    cfg = load_policy_file(REPO_ROOT / "depveridian.example.yaml")
    assert SeverityLevel.CRITICAL in cfg.vulnerabilities.fail_on
    assert SeverityLevel.HIGH in cfg.vulnerabilities.fail_on


def test_action_yml_schema_and_security_hygiene() -> None:
    action_path = REPO_ROOT / "action.yml"
    assert action_path.is_file()
    data = yaml.safe_load(action_path.read_text(encoding="utf-8"))

    assert data["name"] == "Depveridian Dependency Security Gate"
    assert data["runs"]["using"] == "composite"
    for key in ("mode", "target", "base-ref", "head-ref", "policy", "format", "output-file"):
        assert key in data["inputs"]
    assert "exit-code" in data["outputs"]
    assert "report-path" in data["outputs"]

    steps = data["runs"]["steps"]
    setup_step = steps[0]
    # Must be SHA-pinned (40 hex chars after @)
    ref = setup_step["uses"].split("@", 1)[1].split(" ", 1)[0]
    assert len(ref) == 40
    assert all(ch in "0123456789abcdef" for ch in ref)

    # Ensure inputs are passed via env, not raw ${{ inputs.* }} inside bash run scripts
    run_script = steps[1]["run"]
    assert "${{ inputs." not in run_script


def test_dependency_gate_workflow_minimal_permissions_and_pinned_checkout() -> None:
    wf_path = REPO_ROOT / ".github" / "workflows" / "dependency-gate.yml"
    assert wf_path.is_file()
    wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))

    # PyYAML safe_load parses bare `on:` key as True
    triggers = wf.get("on", wf.get(True))
    assert "pull_request" in triggers
    assert "pull_request_target" not in triggers
    assert wf["permissions"] == {"contents": "read"}

    checkout_step = wf["jobs"]["dependency-gate"]["steps"][0]
    sha = checkout_step["uses"].split("@", 1)[1].split(" ", 1)[0]
    assert len(sha) == 40
