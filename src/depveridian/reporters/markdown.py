"""Markdown reporter suitable for GitHub PR summaries and job summaries."""

from __future__ import annotations

from depveridian.analysis import DependencyDiffReport
from depveridian.schemas import PolicyOutcome, ScanReport


def render_markdown_report(
    report: ScanReport,
    *,
    diff_report: DependencyDiffReport | None = None,
) -> str:
    """Render a ScanReport (and optional diff details) as escaped Markdown."""
    gate_badge = {
        PolicyOutcome.PASS: "PASS",
        PolicyOutcome.FAIL: "FAIL",
        PolicyOutcome.INCONCLUSIVE: "INCONCLUSIVE",
        PolicyOutcome.WARN: "WARN",
        PolicyOutcome.EXEMPTED: "EXEMPTED",
    }.get(report.gate_outcome, report.gate_outcome.value)

    lines: list[str] = [
        "# Depveridian Security Report",
        "",
        f"- **Target:** `{_md_escape(report.target)}`",
        f"- **Gate Outcome:** **{gate_badge}** (exit code `{int(report.exit_code)}`)",
        f"- **Tool Version:** `{report.tool_version}`",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "|---|---|",
        f"| Total dependencies | {report.summary.total_dependencies} |",
        f"| Verified in registry | {report.summary.verified_dependencies} |",
        f"| Missing package/version | {report.summary.missing_dependencies} |",
        f"| Unverified / inconclusive | {report.summary.unverified_dependencies} |",
        f"| Total findings | {len(report.findings)} |",
        "",
    ]

    if diff_report is not None:
        lines.extend(["## Dependency Changes", ""])
        for bullet in diff_report.summary_bullets:
            lines.append(f"- {_md_escape(bullet)}")
        if diff_report.changes:
            lines.extend(
                [
                    "",
                    "| Ecosystem | Package | Change | Old | New |",
                    "|---|---|---|---|---|",
                ]
            )
            for ch in diff_report.changes:
                lines.append(
                    f"| `{ch.ecosystem.value}` | `{_md_escape(ch.normalized_name)}` | "
                    f"`{ch.change_kind.value}` | `{_md_escape(ch.old_version or '-')}` | "
                    f"`{_md_escape(ch.new_version or '-')}` |"
                )
        lines.append("")

    lines.extend(["## Findings", ""])
    if not report.findings:
        lines.append("No security or policy findings detected within the current scan scope.")
    else:
        lines.extend(
            [
                "| ID | Severity | Outcome | Package | Title |",
                "|---|---|---|---|---|",
            ]
        )
        for f in report.findings:
            lines.append(
                f"| `{_md_escape(f.finding_id)}` | **{f.severity.value}** | "
                f"`{f.policy_outcome.value}` | `{_md_escape(f.package_name)}` | "
                f"{_md_escape(f.title)} |"
            )

    if report.coverage_notes or report.limitations:
        lines.extend(["", "## Coverage and Limitations", ""])
        for note in [*report.coverage_notes, *report.limitations]:
            lines.append(f"- {_md_escape(note)}")

    return "\n".join(lines) + "\n"


def _md_escape(text: str) -> str:
    cleaned = "".join(ch if ch >= " " or ch == "\t" else " " for ch in text)
    return cleaned.replace("|", "\\|").replace("`", "'").replace("\n", " ")
