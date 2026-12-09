"""SARIF 2.1.0 security finding emitter compatible with GitHub Code Scanning."""

from __future__ import annotations

import json
from typing import Any

from depveridian import __version__
from depveridian.schemas import ScanReport, SecurityFinding, SeverityLevel

_SARIF_LEVEL_MAP = {
    SeverityLevel.CRITICAL: "error",
    SeverityLevel.HIGH: "error",
    SeverityLevel.MEDIUM: "warning",
    SeverityLevel.LOW: "note",
    SeverityLevel.INFO: "note",
    SeverityLevel.UNKNOWN: "note",
}


def render_sarif_report(report: ScanReport) -> str:
    """Serialize a ScanReport to a SARIF 2.1.0 JSON document."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in report.findings:
        rule_id = _rule_id_for(finding)
        if rule_id not in rules_by_id:
            rules_by_id[rule_id] = {
                "id": rule_id,
                "name": finding.category.value.replace("_", " ").title().replace(" ", ""),
                "shortDescription": {"text": finding.category.value.replace("_", " ").capitalize()},
                "help": {"text": finding.remediation},
                "properties": {
                    "signalClassification": finding.signal_classification.value,
                },
            }

        location: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {
                    "uri": finding.affected_file or report.target,
                }
            }
        }
        if finding.affected_line is not None:
            location["physicalLocation"]["region"] = {"startLine": finding.affected_line}

        results.append(
            {
                "ruleId": rule_id,
                "level": _SARIF_LEVEL_MAP.get(finding.severity, "note"),
                "message": {"text": f"{finding.title}: {finding.message}"},
                "locations": [location],
                "partialFingerprints": {"depveridianFindingId": finding.finding_id},
                "properties": {
                    "findingId": finding.finding_id,
                    "ecosystem": finding.ecosystem.value,
                    "package": finding.normalized_name,
                    "purl": finding.purl,
                    "severity": finding.severity.value,
                    "policyOutcome": finding.policy_outcome.value,
                },
            }
        )

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Depveridian",
                        "version": __version__,
                        "informationUri": "https://github.com/jeromeprince777/depveridian",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2)


def _rule_id_for(finding: SecurityFinding) -> str:
    return f"DV-{finding.category.value.upper().replace('_', '-')}"
