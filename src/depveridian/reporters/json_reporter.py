"""JSON reporter for structured ScanReport output."""

from __future__ import annotations

from depveridian.schemas import ScanReport


def render_json_report(report: ScanReport) -> str:
    """Serialize a ScanReport to deterministic, indented JSON."""
    return report.model_dump_json(indent=2)
