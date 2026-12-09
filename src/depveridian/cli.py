"""Command-line interface entrypoint for Depveridian."""

from __future__ import annotations

import asyncio
from enum import StrEnum
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from depveridian import APP_NAME, __version__
from depveridian.analysis import DependencyDiffEngine, DependencyDiffReport, VerificationEngine
from depveridian.cache import SQLiteCache
from depveridian.config import DepveridianSettings
from depveridian.demo import run_offline_demo
from depveridian.mcp_server import create_mcp_server
from depveridian.parsers import parse_target
from depveridian.policies import (
    PolicyConfig,
    PolicyConfigError,
    PolicyEvaluator,
    load_default_policy,
    load_policy_file,
)
from depveridian.reporters import (
    build_scan_report,
    render_cyclonedx_sbom,
    render_html_report,
    render_json_report,
    render_markdown_report,
    render_sarif_report,
    render_terminal_report,
)
from depveridian.schemas import Ecosystem, ExitCode, ScanReport

app = typer.Typer(
    name="depveridian",
    help="Trust your dependencies. Verify before you install.",
    no_args_is_help=True,
)
cache_app = typer.Typer(help="Inspect or clear the local SQLite metadata cache.")
app.add_typer(cache_app, name="cache")


class OutputFormat(StrEnum):
    """Supported CLI output formats."""

    TERMINAL = "terminal"
    JSON = "json"
    MARKDOWN = "markdown"
    HTML = "html"
    SARIF = "sarif"


class SbomFormat(StrEnum):
    """Supported SBOM formats."""

    CYCLONEDX = "cyclonedx"


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"{APP_NAME} {__version__}")
        raise typer.Exit(code=int(ExitCode.PASSED))


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show the Depveridian version and exit.",
            callback=_version_callback,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Depveridian software supply chain verification CLI."""


@app.command()
def verify(
    package_name: Annotated[
        str, typer.Argument(help="Package name to verify before installation.")
    ],
    ecosystem: Annotated[
        Ecosystem,
        typer.Option("--ecosystem", "-e", help="Package ecosystem (pypi or npm)."),
    ] = Ecosystem.PYPI,
    pkg_version: Annotated[
        str | None,
        typer.Option("--pkg-version", help="Optional exact package version to verify."),
    ] = None,
    policy: Annotated[
        Path | None,
        typer.Option("--policy", "-p", help="Path to depveridian.yaml."),
    ] = None,
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f"),
    ] = OutputFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write report to file."),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option("--offline", help="Use local cache only."),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Show detailed columns/notes."),
    ] = False,
) -> None:
    """Verify a single package name (and optional version) against public registries."""
    policy_cfg = _load_policy_or_exit(policy)
    settings = _build_settings(offline=offline)
    engine = _build_verification_engine(settings, policy_cfg)

    bundle = asyncio.run(engine.verify_package(package_name, ecosystem, version=pkg_version))
    evaluation = PolicyEvaluator(policy_cfg).evaluate_bundle(bundle)
    scan_report = build_scan_report(
        target=f"{ecosystem.value}:{package_name}",
        bundle=bundle,
        evaluation=evaluation,
    )
    _emit_report(scan_report, output_format=output_format, output_path=output, verbose=verbose)
    raise typer.Exit(code=int(scan_report.exit_code))


@app.command()
def scan(
    target: Annotated[
        Path,
        typer.Argument(help="Manifest file or repository directory to scan."),
    ] = Path("."),
    policy: Annotated[
        Path | None,
        typer.Option("--policy", "-p", help="Path to depveridian.yaml."),
    ] = None,
    include_imports: Annotated[
        bool,
        typer.Option(
            "--imports",
            help="Also inspect Python AST imports for undeclared dependencies.",
        ),
    ] = False,
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f"),
    ] = OutputFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write report to file."),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option("--offline", help="Use local cache only."),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v"),
    ] = False,
) -> None:
    """Scan dependency manifests and lockfiles without executing target code."""
    if not target.exists():
        typer.echo(f"Error: target path does not exist: {target}", err=True)
        raise typer.Exit(code=int(ExitCode.INVALID_INPUT))

    policy_cfg = _load_policy_or_exit(policy)
    settings = _build_settings(offline=offline)
    engine = _build_verification_engine(settings, policy_cfg)

    try:
        bundle = asyncio.run(engine.verify_target(target))
        if include_imports:
            extra_records = engine.inspect_python_imports(target, inventory=bundle.inventory)
            if extra_records:
                bundle.inventory.records.extend(extra_records)
                bundle = asyncio.run(engine.verify_inventory(bundle.inventory))
    except (ValueError, OSError) as exc:
        typer.echo(f"Error scanning target: {exc}", err=True)
        raise typer.Exit(code=int(ExitCode.INVALID_INPUT)) from exc

    evaluation = PolicyEvaluator(policy_cfg).evaluate_bundle(bundle)
    scan_report = build_scan_report(target=target.as_posix(), bundle=bundle, evaluation=evaluation)
    _emit_report(scan_report, output_format=output_format, output_path=output, verbose=verbose)
    raise typer.Exit(code=int(scan_report.exit_code))


@app.command()
def diff(
    repo: Annotated[
        Path,
        typer.Option("--repo", help="Git repository path."),
    ] = Path("."),
    base: Annotated[
        str,
        typer.Option("--base", help="Baseline Git revision."),
    ] = "main",
    head: Annotated[
        str,
        typer.Option("--head", help="Candidate Git revision."),
    ] = "HEAD",
    policy: Annotated[
        Path | None,
        typer.Option("--policy", "-p", help="Trusted baseline policy."),
    ] = None,
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f"),
    ] = OutputFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write report to file."),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option("--offline", help="Use local cache only."),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v"),
    ] = False,
) -> None:
    """Compare dependency inventories and findings between two Git revisions."""
    policy_cfg = _load_policy_or_exit(policy)
    settings = _build_settings(offline=offline)
    engine = _build_verification_engine(settings, policy_cfg)
    diff_engine = DependencyDiffEngine(engine)

    try:
        diff_report = asyncio.run(diff_engine.compare_revisions(repo, base_ref=base, head_ref=head))
    except ValueError as exc:
        typer.echo(f"Invalid Git diff input: {exc}", err=True)
        raise typer.Exit(code=int(ExitCode.INVALID_INPUT)) from exc
    except RuntimeError as exc:
        typer.echo(f"Operational failure: {exc}", err=True)
        raise typer.Exit(code=int(ExitCode.OPERATIONAL_FAILURE)) from exc

    evaluation = PolicyEvaluator(policy_cfg).evaluate_diff(diff_report)
    scan_report = build_scan_report(
        target=f"{repo.as_posix()} ({base}..{head})",
        diff_report=diff_report,
        evaluation=evaluation,
    )
    _emit_report(
        scan_report,
        output_format=output_format,
        output_path=output,
        diff_report=diff_report,
        verbose=verbose,
    )
    raise typer.Exit(code=int(scan_report.exit_code))


@app.command()
def gate(
    target: Annotated[
        Path,
        typer.Argument(help="Target manifest or directory."),
    ] = Path("."),
    policy: Annotated[
        Path,
        typer.Option("--policy", "-p"),
    ] = Path("depveridian.yaml"),
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f"),
    ] = OutputFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o"),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option("--offline"),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v"),
    ] = False,
) -> None:
    """Evaluate target dependencies against a required security policy file."""
    if not target.exists():
        typer.echo(f"Error: target path does not exist: {target}", err=True)
        raise typer.Exit(code=int(ExitCode.INVALID_INPUT))
    if not policy.exists():
        typer.echo(f"Error: policy file does not exist: {policy}", err=True)
        raise typer.Exit(code=int(ExitCode.INVALID_INPUT))

    policy_cfg = _load_policy_or_exit(policy)
    settings = _build_settings(offline=offline)
    engine = _build_verification_engine(settings, policy_cfg)
    bundle = asyncio.run(engine.verify_target(target))
    evaluation = PolicyEvaluator(policy_cfg).evaluate_bundle(bundle)
    scan_report = build_scan_report(target=target.as_posix(), bundle=bundle, evaluation=evaluation)
    _emit_report(scan_report, output_format=output_format, output_path=output, verbose=verbose)
    raise typer.Exit(code=int(scan_report.exit_code))


@app.command()
def explain(
    finding_id: Annotated[
        str,
        typer.Argument(help="Finding ID (e.g., from JSON/terminal report)."),
    ],
    report_file: Annotated[
        Path | None,
        typer.Option("--report", "-r", help="Optional JSON ScanReport file to inspect."),
    ] = None,
) -> None:
    """Explain a structured security finding ID and its evidence/remediation."""
    if report_file is not None:
        if not report_file.is_file():
            typer.echo(f"Error: report file not found: {report_file}", err=True)
            raise typer.Exit(code=int(ExitCode.INVALID_INPUT))
        report_obj = ScanReport.model_validate_json(report_file.read_text(encoding="utf-8"))
        match = next((f for f in report_obj.findings if f.finding_id == finding_id), None)
        if match is None:
            typer.echo(f"Finding ID '{finding_id}' not found in {report_file}", err=True)
            raise typer.Exit(code=int(ExitCode.INVALID_INPUT))
        typer.echo(match.model_dump_json(indent=2))
        raise typer.Exit(code=int(ExitCode.PASSED))

    parts = finding_id.split("-")
    if len(parts) < 4 or parts[0] != "DV":
        typer.echo(
            f"Invalid finding ID format '{finding_id}'. "
            "Expected prefix DV-<ECO>-<CATEGORY>-<HASH>.",
            err=True,
        )
        raise typer.Exit(code=int(ExitCode.INVALID_INPUT))
    typer.echo(
        f"Finding ID: {finding_id}\n"
        f"Ecosystem: {parts[1].lower()}\n"
        f"Category: {'-'.join(parts[2:-1]).lower()}\n"
        "Pass --report <report.json> to inspect full evidence, sources, and remediation."
    )


@app.command()
def report(
    target: Annotated[
        Path,
        typer.Argument(help="Manifest file or directory to scan."),
    ] = Path("."),
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f"),
    ] = OutputFormat.MARKDOWN,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o"),
    ] = None,
    policy: Annotated[
        Path | None,
        typer.Option("--policy", "-p"),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option("--offline"),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v"),
    ] = True,
) -> None:
    """Generate a structured security report for a target manifest or directory."""
    scan(
        target=target,
        policy=policy,
        include_imports=False,
        output_format=output_format,
        output=output,
        offline=offline,
        verbose=verbose,
    )


@app.command()
def demo(
    output_format: Annotated[
        OutputFormat,
        typer.Option("--format", "-f"),
    ] = OutputFormat.TERMINAL,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o"),
    ] = None,
) -> None:
    """Run a deterministic offline demonstration without network access or credentials."""
    scan_report, diff_report = asyncio.run(run_offline_demo())
    _emit_report(
        scan_report,
        output_format=output_format,
        output_path=output,
        diff_report=diff_report,
        verbose=True,
    )


@app.command()
def sbom(
    target: Annotated[
        Path,
        typer.Argument(help="Manifest file or repository directory."),
    ] = Path("."),
    sbom_format: Annotated[
        SbomFormat,
        typer.Option("--format", "-f"),
    ] = SbomFormat.CYCLONEDX,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write CycloneDX SBOM to file."),
    ] = None,
    verify_licenses: Annotated[
        bool,
        typer.Option("--verify/--no-verify", help="Enrich SBOM with registry license metadata."),
    ] = False,
    offline: Annotated[
        bool,
        typer.Option("--offline"),
    ] = False,
) -> None:
    """Generate a CycloneDX 1.5 JSON SBOM for discovered dependencies."""
    if not target.exists():
        typer.echo(f"Error: target path does not exist: {target}", err=True)
        raise typer.Exit(code=int(ExitCode.INVALID_INPUT))
    _ = sbom_format
    try:
        inventory = parse_target(target)
    except (ValueError, OSError) as exc:
        typer.echo(f"Error parsing target for SBOM: {exc}", err=True)
        raise typer.Exit(code=int(ExitCode.INVALID_INPUT)) from exc

    bundle = None
    if verify_licenses:
        settings = _build_settings(offline=offline)
        engine = VerificationEngine(
            settings=settings, scan_vulnerabilities=False, check_similarity=False
        )
        bundle = asyncio.run(engine.verify_inventory(inventory))

    rendered = render_cyclonedx_sbom(inventory, bundle=bundle)
    if output is not None:
        output.write_text(rendered, encoding="utf-8")
    else:
        typer.echo(rendered)


@app.command()
def mcp(
    workspace: Annotated[
        Path | None,
        typer.Option(
            "--workspace",
            "-w",
            help="Authorized workspace root for read-only manifest/diff inspection.",
        ),
    ] = None,
    offline: Annotated[
        bool,
        typer.Option("--offline", help="Serve cached metadata only without outbound requests."),
    ] = False,
) -> None:
    """Start the read-only Depveridian stdio MCP server for AI coding agents."""
    settings = _build_settings(offline=offline)
    server = create_mcp_server(workspace_root=workspace, settings=settings)
    server.run(transport="stdio")


@cache_app.command("status")
def cache_status() -> None:
    """Show local SQLite metadata cache statistics."""
    settings = DepveridianSettings.from_env()
    st = SQLiteCache(settings.cache_dir, default_ttl_seconds=settings.cache_ttl_seconds).status()
    typer.echo(
        f"Cache DB: {st.db_path}\n"
        f"Exists: {st.exists}\n"
        f"Size bytes: {st.size_bytes}\n"
        f"Registry entries: {st.registry_entries}\n"
        f"Advisory entries: {st.advisory_entries}\n"
        f"Stale entries: {st.stale_entries}"
    )


@cache_app.command("clear")
def cache_clear() -> None:
    """Remove all cached registry metadata and OSV advisories."""
    settings = DepveridianSettings.from_env()
    removed = SQLiteCache(settings.cache_dir).clear()
    typer.echo(f"Cleared {removed} cached entries from {settings.cache_dir}")


def _load_policy_or_exit(policy_path: Path | None) -> PolicyConfig:
    if policy_path is None:
        default_local = Path("depveridian.yaml")
        if default_local.is_file():
            policy_path = default_local
        else:
            return load_default_policy()
    try:
        return load_policy_file(policy_path)
    except PolicyConfigError as exc:
        typer.echo(f"Invalid policy configuration: {exc}", err=True)
        raise typer.Exit(code=int(ExitCode.INVALID_INPUT)) from exc


def _build_settings(*, offline: bool) -> DepveridianSettings:
    settings = DepveridianSettings.from_env()
    if offline:
        return settings.model_copy(update={"offline": True})
    return settings


def _build_verification_engine(
    settings: DepveridianSettings,
    policy_cfg: PolicyConfig,
) -> VerificationEngine:
    return VerificationEngine(
        settings=settings,
        private_patterns=policy_cfg.registries.private_patterns,
        scan_vulnerabilities=policy_cfg.vulnerabilities.scan_resolved_versions,
        check_similarity=policy_cfg.typosquatting.enabled,
    )


def _emit_report(
    scan_report: ScanReport,
    *,
    output_format: OutputFormat,
    output_path: Path | None,
    diff_report: DependencyDiffReport | None = None,
    verbose: bool = False,
) -> None:
    if output_format is OutputFormat.JSON:
        rendered = render_json_report(scan_report)
        if output_path is not None:
            output_path.write_text(rendered, encoding="utf-8")
        else:
            typer.echo(rendered)
        return

    if output_format is OutputFormat.MARKDOWN:
        rendered = render_markdown_report(scan_report, diff_report=diff_report)
        if output_path is not None:
            output_path.write_text(rendered, encoding="utf-8")
        else:
            typer.echo(rendered)
        return

    if output_format is OutputFormat.HTML:
        rendered = render_html_report(scan_report, diff_report=diff_report)
        if output_path is not None:
            output_path.write_text(rendered, encoding="utf-8")
        else:
            typer.echo(rendered)
        return

    if output_format is OutputFormat.SARIF:
        rendered = render_sarif_report(scan_report)
        if output_path is not None:
            output_path.write_text(rendered, encoding="utf-8")
        else:
            typer.echo(rendered)
        return

    if output_path is not None:
        console = Console(record=True, width=110)
        render_terminal_report(
            scan_report, console=console, diff_report=diff_report, verbose=verbose
        )
        output_path.write_text(console.export_text(), encoding="utf-8")
    else:
        render_terminal_report(scan_report, diff_report=diff_report, verbose=verbose)


if __name__ == "__main__":
    app()
