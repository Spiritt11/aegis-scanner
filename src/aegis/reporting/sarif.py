"""SARIF 2.1.0 report renderer for GitHub Code Scanning (API.md §3.2).

Renderers expect a result already redacted by `aegis.reporting.render_report`.
"""

from __future__ import annotations

import json
from typing import Any

from aegis.domain.enums import Severity
from aegis.domain.models import ScanResult

_SARIF_SCHEMA = "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json"

_SEVERITY_TO_SARIF_LEVEL: dict[Severity, str] = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def render_sarif(result: ScanResult) -> str:
    """Render `ScanResult` as SARIF 2.1.0 JSON."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    sarif_results: list[dict[str, Any]] = []

    for finding in result.findings:
        if finding.rule_id not in rules_by_id:
            rule_entry: dict[str, Any] = {
                "id": finding.rule_id,
                "name": finding.title,
                "shortDescription": {"text": finding.title},
            }
            if finding.cwe:
                rule_entry["properties"] = {"tags": ["security", finding.cwe]}
            rules_by_id[finding.rule_id] = rule_entry

        msg_text = finding.message
        if finding.triage.rationale:
            msg_text = f"{msg_text}\n\nTriage: {finding.triage.rationale}"

        entry: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": _SEVERITY_TO_SARIF_LEVEL.get(finding.effective_severity(), "warning"),
            "message": {"text": msg_text},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": finding.location.file},
                        "region": {
                            "startLine": finding.location.start_line,
                            "endLine": finding.location.end_line,
                            "startColumn": finding.location.start_col,
                            "endColumn": finding.location.end_col,
                        },
                    }
                }
            ],
            "partialFingerprints": {
                "primaryLocationLineHash": finding.fingerprint,
            },
        }
        if finding.is_suppressed():
            justification = finding.triage.rationale or "Suppressed as false positive"
            entry["suppressions"] = [{"kind": "external", "justification": justification}]
        sarif_results.append(entry)

    sarif_doc: dict[str, Any] = {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": result.tool_name,
                        "version": result.tool_version,
                        "rules": [rules_by_id[k] for k in sorted(rules_by_id)],
                    }
                },
                "results": sarif_results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)
