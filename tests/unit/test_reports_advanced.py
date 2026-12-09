"""Unit and security tests for standalone HTML, SARIF 2.1.0, and CycloneDX SBOM emitters."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from depveridian.cli import app
from depveridian.demo import run_offline_demo
from depveridian.parsers import parse_target
from depveridian.reporters import (
    render_cyclonedx_sbom,
    render_html_report,
    render_sarif_report,
)
from depveridian.schemas import (
    ConfidenceLevel,
    Ecosystem,
    EvidenceSource,
    FindingCategory,
    PolicyOutcome,
    SecurityFinding,
    SeverityLevel,
    SignalClassification,
)


async def test_html_report_escapes_xss_and_sanitizes_urls() -> None:
    report, diff_report = await run_offline_demo()
    malicious_finding = SecurityFinding(
        finding_id="DV-PYPI-MISSING-PACKAGE-XSS12345",
        package_name='<script>alert("xss")</script>',
        normalized_name='<script>alert("xss")</script>',
        ecosystem=Ecosystem.PYPI,
        category=FindingCategory.MISSING_PACKAGE,
        signal_classification=SignalClassification.CONFIRMED_SECURITY_FINDING,
        severity=SeverityLevel.CRITICAL,
        confidence=ConfidenceLevel.HIGH,
        title='<img src=x onerror="alert(1)">',
        message="Untrusted <b>payload</b>",
        evidence_sources=[
            EvidenceSource(name="<evil>", url="javascript:alert(1)"),
            EvidenceSource(name="PyPI", url="https://pypi.org/pypi/requests/json"),
        ],
        affected_file='req"<script>.txt',
        remediation="Escape <all> tags",
        policy_outcome=PolicyOutcome.FAIL,
    )
    poisoned = report.model_copy(
        update={
            "target": '"><script>alert(9)</script>',
            "findings": [malicious_finding, *report.findings],
        }
    )

    html_out = render_html_report(poisoned, diff_report=diff_report)
    assert "<!DOCTYPE html>" in html_out
    assert "<script>alert" not in html_out
    assert "<img src=x" not in html_out
    assert "javascript:alert" not in html_out
    assert "&lt;script&gt;alert" in html_out
    assert 'href="https://pypi.org/pypi/requests/json"' in html_out


async def test_sarif_210_structure_and_mappings() -> None:
    report, _ = await run_offline_demo()
    sarif_raw = render_sarif_report(report)
    doc = json.loads(sarif_raw)

    assert doc["version"] == "2.1.0"
    assert len(doc["runs"]) == 1
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "Depveridian"
    assert len(run["tool"]["driver"]["rules"]) >= 1
    assert len(run["results"]) == len(report.findings)
    levels = {r["level"] for r in run["results"]}
    assert "error" in levels


def test_cyclonedx_sbom_and_cli_formats(tmp_path: Path) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text("requests==2.32.3\n", encoding="utf-8")
    inv = parse_target(req)

    bom_raw = render_cyclonedx_sbom(inv)
    bom = json.loads(bom_raw)
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.5"
    assert len(bom["components"]) == 1
    assert bom["components"][0]["purl"] == "pkg:pypi/requests@2.32.3"

    runner = CliRunner()
    html_file = tmp_path / "report.html"
    res_html = runner.invoke(app, ["demo", "--format", "html", "--output", str(html_file)])
    assert res_html.exit_code == 0
    assert "Depveridian Supply Chain Security Report" in html_file.read_text(encoding="utf-8")

    sarif_file = tmp_path / "report.sarif"
    res_sarif = runner.invoke(app, ["demo", "--format", "sarif", "--output", str(sarif_file)])
    assert res_sarif.exit_code == 0
    assert json.loads(sarif_file.read_text(encoding="utf-8"))["version"] == "2.1.0"

    sbom_file = tmp_path / "bom.json"
    res_sbom = runner.invoke(app, ["sbom", str(req), "--output", str(sbom_file)])
    assert res_sbom.exit_code == 0
    assert json.loads(sbom_file.read_text(encoding="utf-8"))["bomFormat"] == "CycloneDX"
