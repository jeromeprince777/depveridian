"""CLI, reporter, and offline deterministic demo tests."""

from __future__ import annotations

import json
from pathlib import Path

from typer.testing import CliRunner

from depveridian.cli import app
from depveridian.demo import run_offline_demo
from depveridian.reporters import (
    render_json_report,
    render_markdown_report,
    render_terminal_report,
)
from depveridian.schemas import ExitCode, ScanReport


async def test_offline_demo_produces_expected_findings_and_diff() -> None:
    report, diff_report = await run_offline_demo()
    assert report.exit_code is ExitCode.POLICY_VIOLATION
    assert report.summary.total_dependencies == 5
    assert report.summary.verified_dependencies == 3
    assert report.summary.missing_dependencies == 2
    assert any(f.normalized_name == "fastapi-middleware-utils" for f in report.findings)
    assert any(f.normalized_name == "reqeusts" for f in report.findings)
    assert any(f.normalized_name == "demo-insecure-lib" for f in report.findings)
    assert len(diff_report.changes) >= 3

    md = render_markdown_report(report, diff_report=diff_report)
    assert "# Depveridian Security Report" in md
    assert "fastapi-middleware-utils" in md
    assert "## Dependency Changes" in md

    js = render_json_report(report)
    parsed = ScanReport.model_validate_json(js)
    assert parsed.tool_version == "0.1.0"


def test_cli_demo_json_markdown_explain_and_cache(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("DEPVERIDIAN_CACHE_DIR", str(tmp_path / "cache"))
    runner = CliRunner()

    demo_term = runner.invoke(app, ["demo"])
    assert demo_term.exit_code == 0
    assert "Depveridian Supply Chain Report" in demo_term.stdout

    report_out = tmp_path / "demo-report.json"
    demo_json = runner.invoke(app, ["demo", "--format", "json", "--output", str(report_out)])
    assert demo_json.exit_code == 0
    data = json.loads(report_out.read_text(encoding="utf-8"))
    first_id = data["findings"][0]["finding_id"]

    explain_res = runner.invoke(app, ["explain", first_id, "--report", str(report_out)])
    assert explain_res.exit_code == 0
    assert first_id in explain_res.stdout

    explain_prefix = runner.invoke(app, ["explain", first_id])
    assert explain_prefix.exit_code == 0
    assert "Ecosystem:" in explain_prefix.stdout

    bad_explain = runner.invoke(app, ["explain", "NOT-AN-ID"])
    assert bad_explain.exit_code == int(ExitCode.INVALID_INPUT)

    cache_st = runner.invoke(app, ["cache", "status"])
    assert cache_st.exit_code == 0
    assert "Cache DB:" in cache_st.stdout

    cache_clr = runner.invoke(app, ["cache", "clear"])
    assert cache_clr.exit_code == 0


def test_cli_invalid_paths_and_terminal_ansi_sanitization(tmp_path: Path) -> None:
    runner = CliRunner()
    missing_scan = runner.invoke(app, ["scan", str(tmp_path / "nope")])
    assert missing_scan.exit_code == int(ExitCode.INVALID_INPUT)

    missing_policy = runner.invoke(
        app, ["gate", str(tmp_path), "--policy", str(tmp_path / "missing.yaml")]
    )
    assert missing_policy.exit_code == int(ExitCode.INVALID_INPUT)

    bad_policy = tmp_path / "bad.yaml"
    bad_policy.write_text("version: 999\n", encoding="utf-8")
    bad_gate = runner.invoke(app, ["gate", str(tmp_path), "--policy", str(bad_policy)])
    assert bad_gate.exit_code == int(ExitCode.INVALID_INPUT)


async def test_terminal_reporter_strips_ansi_sequences() -> None:
    from rich.console import Console

    report, _ = await run_offline_demo()
    poisoned = report.model_copy(update={"target": "bad\x1b[31m-ansi-[red]markup[/red]"})
    console = Console(record=True, width=120)
    render_terminal_report(poisoned, console=console, verbose=True)
    text = console.export_text()
    assert "\x1b[31m" not in text
