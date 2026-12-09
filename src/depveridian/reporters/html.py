"""Standalone offline HTML security report generator with strict XSS escaping."""

from __future__ import annotations

import html
from urllib.parse import urlparse

from depveridian.analysis import DependencyDiffReport
from depveridian.schemas import PolicyOutcome, ScanReport, SecurityFinding, SeverityLevel


def render_html_report(
    report: ScanReport,
    *,
    diff_report: DependencyDiffReport | None = None,
) -> str:
    """Render a standalone offline HTML report with all untrusted fields escaped."""
    gate_badge_class = {
        PolicyOutcome.PASS: "badge-pass",
        PolicyOutcome.FAIL: "badge-fail",
        PolicyOutcome.INCONCLUSIVE: "badge-warn",
    }.get(report.gate_outcome, "badge-warn")

    findings_rows = "\n".join(_render_finding_row(f) for f in report.findings)
    if not findings_rows:
        findings_rows = (
            '<tr><td colspan="6" class="empty">No security or policy findings detected '
            "within the current scan scope.</td></tr>"
        )

    diff_section = _render_diff_section(diff_report) if diff_report is not None else ""
    notes_items = "\n".join(
        f"<li>{_esc(note)}</li>" for note in [*report.coverage_notes, *report.limitations]
    )
    severity_bars = _render_severity_bars(report)

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Depveridian Security Report — {_esc(report.target)}</title>
  <style>
    :root {{
      --bg: #0d1117;
      --surface: #161b22;
      --forest: #0f2e22;
      --emerald: #10b981;
      --emerald-soft: #34d399;
      --border: #26342e;
      --text: #e6edf3;
      --muted: #9ca3af;
      --danger: #ef4444;
      --warn: #f59e0b;
      --info: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 2rem 1.25rem;
      background: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      line-height: 1.5;
    }}
    .container {{ max-width: 1120px; margin: 0 auto; }}
    header {{
      background: linear-gradient(135deg, var(--forest), var(--surface));
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.5rem;
      margin-bottom: 1.5rem;
    }}
    .header-top {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 1rem;
    }}
    h1 {{ margin: 0; font-size: 1.5rem; color: #ffffff; }}
    .meta {{ color: var(--muted); font-size: 0.9rem; margin-top: 0.4rem; }}
    .badge {{
      display: inline-block;
      padding: 0.35rem 0.75rem;
      border-radius: 999px;
      font-weight: 700;
      font-size: 0.85rem;
      letter-spacing: 0.03em;
    }}
    .badge-pass {{
      background: rgba(16, 185, 129, 0.18);
      color: var(--emerald-soft);
      border: 1px solid var(--emerald);
    }}
    .badge-fail {{
      background: rgba(239, 68, 68, 0.18);
      color: #fca5a5;
      border: 1px solid var(--danger);
    }}
    .badge-warn {{
      background: rgba(245, 158, 11, 0.18);
      color: #fcd34d;
      border: 1px solid var(--warn);
    }}
    .grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 1rem;
      margin-bottom: 1.5rem;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 1rem 1.25rem;
    }}
    .card .label {{ font-size: 0.8rem; color: var(--muted); text-transform: uppercase; }}
    .card .value {{
      font-size: 1.75rem;
      font-weight: 700;
      color: var(--emerald-soft);
      margin-top: 0.25rem;
    }}
    section {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 1.25rem;
      margin-bottom: 1.5rem;
      overflow-x: auto;
    }}
    h2 {{ margin-top: 0; font-size: 1.1rem; color: #ffffff; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.9rem; }}
    th, td {{
      text-align: left;
      padding: 0.65rem 0.75rem;
      border-bottom: 1px solid #222933;
      vertical-align: top;
    }}
    th {{ color: var(--muted); font-weight: 600; }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 0.85em;
      background: rgba(255, 255, 255, 0.06);
      padding: 0.15rem 0.35rem;
      border-radius: 4px;
    }}
    a {{ color: var(--emerald-soft); }}
    .sev-CRITICAL, .sev-HIGH {{ color: #fca5a5; font-weight: 700; }}
    .sev-MEDIUM {{ color: #fcd34d; font-weight: 700; }}
    .sev-LOW, .sev-INFO {{ color: #7dd3fc; }}
    .sev-UNKNOWN {{ color: #d8b4fe; }}
    .bar-row {{ display: flex; align-items: center; gap: 0.75rem; margin: 0.4rem 0; }}
    .bar-label {{ width: 95px; font-size: 0.8rem; color: var(--muted); }}
    .bar-track {{
      flex: 1;
      height: 10px;
      background: #0d1117;
      border-radius: 999px;
      overflow: hidden;
    }}
    .bar-fill {{ height: 100%; background: var(--emerald); }}
    .empty {{ color: var(--muted); text-align: center; padding: 1.5rem; }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div class="header-top">
        <div>
          <h1>Depveridian Supply Chain Security Report</h1>
          <div class="meta">
            Target: <code>{_esc(report.target)}</code> &middot;
            Generated: <code>{_esc(report.generated_at.isoformat())}</code> &middot;
            Version: <code>{_esc(report.tool_version)}</code>
          </div>
        </div>
        <span class="badge {gate_badge_class}">
          {_esc(report.gate_outcome.value)} (exit {int(report.exit_code)})
        </span>
      </div>
    </header>

    <div class="grid">
      <div class="card">
        <div class="label">Total Dependencies</div>
        <div class="value">{report.summary.total_dependencies}</div>
      </div>
      <div class="card">
        <div class="label">Verified</div>
        <div class="value">{report.summary.verified_dependencies}</div>
      </div>
      <div class="card">
        <div class="label">Missing</div>
        <div class="value">{report.summary.missing_dependencies}</div>
      </div>
      <div class="card">
        <div class="label">Unverified</div>
        <div class="value">{report.summary.unverified_dependencies}</div>
      </div>
      <div class="card">
        <div class="label">Total Findings</div>
        <div class="value">{len(report.findings)}</div>
      </div>
    </div>

    {severity_bars}
    {diff_section}

    <section>
      <h2>Security &amp; Policy Findings</h2>
      <table>
        <thead>
          <tr>
            <th>ID</th>
            <th>Severity</th>
            <th>Outcome</th>
            <th>Package</th>
            <th>Details &amp; Evidence</th>
            <th>Remediation</th>
          </tr>
        </thead>
        <tbody>
          {findings_rows}
        </tbody>
      </table>
    </section>

    <section>
      <h2>Scan Coverage &amp; Limitations</h2>
      <ul>
        {notes_items}
      </ul>
    </section>
  </div>
</body>
</html>
"""


def _render_finding_row(f: SecurityFinding) -> str:
    sources_html = ""
    if f.evidence_sources:
        parts: list[str] = []
        for src in f.evidence_sources:
            safe_url = _safe_http_url(src.url)
            if safe_url:
                parts.append(
                    f'<a href="{_esc(safe_url)}" rel="noopener noreferrer">{_esc(src.name)}</a>'
                )
            else:
                parts.append(_esc(src.name))
        sources_html = f'<div class="meta">Sources: {", ".join(parts)}</div>'

    loc_html = ""
    if f.affected_file:
        line_suffix = f":{f.affected_line}" if f.affected_line else ""
        loc_html = (
            f'<div class="meta">Location: <code>{_esc(f.affected_file + line_suffix)}</code></div>'
        )

    return (
        "<tr>"
        f"<td><code>{_esc(f.finding_id)}</code></td>"
        f'<td><span class="sev-{_esc(f.severity.value)}">{_esc(f.severity.value)}</span></td>'
        f"<td><code>{_esc(f.policy_outcome.value)}</code></td>"
        f"<td><code>{_esc(f.package_name)}</code> ({_esc(f.ecosystem.value)})</td>"
        f"<td><strong>{_esc(f.title)}</strong><div>{_esc(f.message)}</div>{loc_html}{sources_html}</td>"
        f"<td>{_esc(f.remediation)}</td>"
        "</tr>"
    )


def _render_diff_section(diff_report: DependencyDiffReport) -> str:
    bullets = "\n".join(f"<li>{_esc(b)}</li>" for b in diff_report.summary_bullets)
    rows = "\n".join(
        "<tr>"
        f"<td><code>{_esc(c.ecosystem.value)}</code></td>"
        f"<td><code>{_esc(c.normalized_name)}</code></td>"
        f"<td><code>{_esc(c.change_kind.value)}</code></td>"
        f"<td><code>{_esc(c.old_version or '-')}</code></td>"
        f"<td><code>{_esc(c.new_version or '-')}</code></td>"
        "</tr>"
        for c in diff_report.changes
    )
    table_html = (
        "<table><thead><tr><th>Ecosystem</th><th>Package</th><th>Change</th>"
        f"<th>Old</th><th>New</th></tr></thead><tbody>{rows}</tbody></table>"
        if rows
        else ""
    )
    return (
        "<section>"
        f"<h2>Dependency Changes ({_esc(diff_report.base_ref)} &rarr; "
        f"{_esc(diff_report.head_ref)})</h2>"
        f"<ul>{bullets}</ul>"
        f"{table_html}"
        "</section>"
    )


def _render_severity_bars(report: ScanReport) -> str:
    total = max(1, len(report.findings))
    bars: list[str] = []
    for sev in SeverityLevel:
        count = report.summary.findings_by_severity.get(sev, 0)
        if count == 0:
            continue
        pct = min(100, round((count / total) * 100))
        bars.append(
            '<div class="bar-row">'
            f'<div class="bar-label">{_esc(sev.value)} ({count})</div>'
            f'<div class="bar-track"><div class="bar-fill" style="width: {pct}%"></div></div>'
            "</div>"
        )
    if not bars:
        return ""
    return f"<section><h2>Findings by Severity</h2>{''.join(bars)}</section>"


def _esc(text: str) -> str:
    return html.escape(text, quote=True)


def _safe_http_url(url: str | None) -> str | None:
    if not url:
        return None
    parsed = urlparse(url.strip())
    if parsed.scheme in {"https", "http"} and parsed.netloc:
        return url.strip()
    return None
