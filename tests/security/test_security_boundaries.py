"""Adversarial security boundary tests: SSRF, traversal, injection, YAML, privacy."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from rich.console import Console

from depveridian.analysis import VerificationEngine, validate_git_ref
from depveridian.cache import SQLiteCache
from depveridian.config import DepveridianSettings
from depveridian.mcp_server import create_mcp_server
from depveridian.parsers import parse_manifest_file, parse_requirements_file
from depveridian.policies import PolicyConfigError, PolicyEvaluator, load_policy_from_text
from depveridian.registries import BoundedRegistryHTTPClient, validate_outbound_url
from depveridian.reporters import render_html_report, render_markdown_report, render_terminal_report
from depveridian.schemas import (
    ConfidenceLevel,
    Ecosystem,
    EvidenceSource,
    ExitCode,
    FindingCategory,
    PolicyOutcome,
    ScanReport,
    SecurityFinding,
    SeverityLevel,
    SignalClassification,
)


@pytest.mark.parametrize(
    "ssrf_url",
    [
        "http://pypi.org/pypi/requests/json",
        "https://127.0.0.1/pypi/requests/json",
        "https://[::1]/pypi/requests/json",
        "https://169.254.169.254/latest/meta-data",
        "https://10.0.0.5/simple",
        "https://192.168.1.10/simple",
        "https://localhost/registry",
        "https://pypi.org.attacker.example/pypi/requests/json",
        "https://token:secret@pypi.org/pypi/requests/json",
    ],
)
def test_ssrf_url_guard_blocks_untrusted_targets(ssrf_url: str) -> None:
    with pytest.raises(ValueError):
        validate_outbound_url(ssrf_url)


async def test_http_client_does_not_follow_redirects_to_ssrf_targets() -> None:
    def redirect_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            302,
            headers={"Location": "http://169.254.169.254/latest/meta-data"},
        )

    settings = DepveridianSettings(max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(redirect_handler)
    ) as client:
        res = await client.get_json("https://pypi.org/pypi/requests/json")

    assert res.unavailable is True
    assert res.status_code == 302


def test_path_traversal_blocked_in_parsers_and_yaml_safe_load(tmp_path: Path) -> None:
    outside = tmp_path.parent / "host_secret.txt"
    outside.write_text("secret-pkg==1.0.0\n", encoding="utf-8")

    with pytest.raises(ValueError, match="Path traversal blocked"):
        parse_manifest_file(outside, root=tmp_path)

    req = tmp_path / "requirements.txt"
    req.write_text("-r ../host_secret.txt\n", encoding="utf-8")
    inv = parse_requirements_file(req, root=tmp_path)
    assert inv.records == []
    assert len(inv.unparsed_entries) == 1

    with pytest.raises(PolicyConfigError):
        load_policy_from_text("!!python/object/apply:subprocess.check_output [['whoami']]")


@pytest.mark.parametrize(
    "bad_ref",
    [
        "--exec=evil",
        "-u",
        "main..HEAD",
        "main;id",
        "HEAD`id`",
        "HEAD$(whoami)",
    ],
)
def test_git_ref_argument_injection_blocked(bad_ref: str) -> None:
    with pytest.raises(ValueError):
        validate_git_ref(bad_ref)


def test_html_markdown_and_terminal_injection_neutralized() -> None:
    finding = SecurityFinding(
        finding_id="DV-NPM-MISSING-PACKAGE-INJ00001",
        package_name="<script>alert(1)</script>|`evil`\x1b[31m",
        normalized_name="evil-pkg",
        ecosystem=Ecosystem.NPM,
        category=FindingCategory.MISSING_PACKAGE,
        signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
        severity=SeverityLevel.CRITICAL,
        confidence=ConfidenceLevel.HIGH,
        title="<svg onload=alert(1)>",
        message="[bold red]spoofed[/bold red]",
        evidence_sources=[EvidenceSource(name="npm", url="data:text/html,<script>1</script>")],
        remediation="Ignore",
        policy_outcome=PolicyOutcome.FAIL,
    )
    report = ScanReport(
        tool_version="0.1.0",
        target="package.json",
        gate_outcome=PolicyOutcome.FAIL,
        exit_code=ExitCode.POLICY_VIOLATION,
        findings=[finding],
    )

    html_out = render_html_report(report)
    assert "<script>alert(1)</script>" not in html_out
    assert "<svg onload=alert(1)>" not in html_out
    assert "data:text/html" not in html_out

    md_out = render_markdown_report(report)
    assert "\\|" in md_out
    assert "\x1b[31m" not in md_out

    console = Console(record=True, width=120)
    render_terminal_report(report, console=console, verbose=True)
    assert "\x1b[31m" not in console.export_text()


async def test_private_package_never_leaks_to_public_registries_and_redacts(
    tmp_path: Path,
) -> None:
    requested: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requested.append(str(request.url))
        return httpx.Response(404)

    settings = DepveridianSettings(cache_dir=tmp_path / "cache", max_retries=0)
    async with BoundedRegistryHTTPClient(
        settings, transport=httpx.MockTransport(handler)
    ) as client:
        engine = VerificationEngine(
            settings=settings,
            http_client=client,
            cache=SQLiteCache(tmp_path / "cache"),
            private_patterns=["corp-secret-*"],
        )
        bundle = await engine.verify_package("corp-secret-auth", Ecosystem.PYPI, version="1.0.0")

    assert requested == []
    policy = load_policy_from_text("version: 1\nprivacy:\n  redact_private_package_names: true\n")
    eval_res = PolicyEvaluator(policy).evaluate_bundle(bundle)
    assert "corp-secret-auth" not in eval_res.findings[0].package_name


async def test_mcp_rejects_traversal_and_invalid_ecosystem(tmp_path: Path) -> None:
    server = create_mcp_server(workspace_root=tmp_path)
    with pytest.raises(Exception) as exc_eco:
        await server.call_tool("verify_package", {"package_name": "requests", "ecosystem": "cargo"})
    assert "Unsupported ecosystem" in str(exc_eco.value.__cause__)

    with pytest.raises(Exception) as exc_path:
        await server.call_tool("evaluate_dependency_policy", {"target_path": "../../etc"})
    assert "Path traversal blocked" in str(exc_path.value.__cause__)
