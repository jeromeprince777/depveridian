"""Rich terminal reporter with ANSI/markup sanitization."""

from __future__ import annotations

import re

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from depveridian.analysis import DependencyDiffReport
from depveridian.schemas import PolicyOutcome, ScanReport, SeverityLevel

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

_SEVERITY_STYLES = {
    SeverityLevel.CRITICAL: "bold red",
    SeverityLevel.HIGH: "red",
    SeverityLevel.MEDIUM: "yellow",
    SeverityLevel.LOW: "cyan",
    SeverityLevel.INFO: "dim",
    SeverityLevel.UNKNOWN: "magenta",
}


def render_terminal_report(
    report: ScanReport,
    *,
    console: Console | None = None,
    diff_report: DependencyDiffReport | None = None,
    verbose: bool = False,
) -> None:
    """Render a ScanReport to a Rich console without executing untrusted escape sequences."""
    out = console or Console()
    gate_style = {
        PolicyOutcome.PASS: "bold green",
        PolicyOutcome.FAIL: "bold red",
        PolicyOutcome.INCONCLUSIVE: "bold yellow",
    }.get(report.gate_outcome, "bold yellow")

    header = (
        f"[bold]Target:[/bold] {_safe(report.target)}\n"
        f"[bold]Gate:[/bold] [{gate_style}]{report.gate_outcome.value}[/{gate_style}] "
        f"(exit code {int(report.exit_code)})\n"
        f"[bold]Dependencies:[/bold] {report.summary.total_dependencies} total | "
        f"{report.summary.verified_dependencies} verified | "
        f"{report.summary.missing_dependencies} missing | "
        f"{report.summary.unverified_dependencies} unverified"
    )
    out.print(Panel(header, title="Depveridian Supply Chain Report", border_style="green"))

    if diff_report is not None:
        diff_table = Table(title="Dependency Changes", show_header=True)
        diff_table.add_column("Ecosystem")
        diff_table.add_column("Package")
        diff_table.add_column("Change")
        diff_table.add_column("Old")
        diff_table.add_column("New")
        for ch in diff_report.changes:
            diff_table.add_row(
                ch.ecosystem.value,
                _safe(ch.normalized_name),
                ch.change_kind.value,
                _safe(ch.old_version or "-"),
                _safe(ch.new_version or "-"),
            )
        if diff_report.changes:
            out.print(diff_table)
        for bullet in diff_report.summary_bullets:
            out.print(f"  * {_safe(bullet)}")

    if not report.findings:
        out.print("[green]No security or policy findings detected in current scan scope.[/green]")
    else:
        table = Table(title="Security & Policy Findings", show_lines=verbose)
        table.add_column("ID", no_wrap=True)
        table.add_column("Severity")
        table.add_column("Outcome")
        table.add_column("Package")
        table.add_column("Title")
        if verbose:
            table.add_column("Remediation")

        for f in report.findings:
            sev_style = _SEVERITY_STYLES.get(f.severity, "white")
            row = [
                _safe(f.finding_id),
                f"[{sev_style}]{f.severity.value}[/{sev_style}]",
                f.policy_outcome.value,
                _safe(f.package_name),
                _safe(f.title),
            ]
            if verbose:
                row.append(_safe(f.remediation))
            table.add_row(*row)
        out.print(table)

    if verbose and (report.coverage_notes or report.limitations):
        out.print("\n[bold]Coverage & Limitations:[/bold]")
        for note in [*report.coverage_notes, *report.limitations]:
            out.print(f"  - {_safe(note)}")


def _safe(text: str) -> str:
    no_ansi = _ANSI_ESCAPE_RE.sub("", text)
    cleaned = "".join(ch if ch >= " " or ch == "\t" else " " for ch in no_ansi)
    return escape(cleaned)
