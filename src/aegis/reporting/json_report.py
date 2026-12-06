"""Deterministic JSON report renderer (API.md §3.1).

Renderers expect a result already redacted by `aegis.reporting.render_report`.
"""

from __future__ import annotations

import json
from typing import Any

from aegis.domain.models import Evidence, Finding, ScanResult


def _evidence_to_dict(ev: Evidence) -> dict[str, str]:
    return {
        "kind": ev.kind,
        "file": ev.file,
        "lines": ev.lines,
        "snippet": ev.snippet,
    }


def finding_to_dict(finding: Finding) -> dict[str, Any]:
    """Serialize a `Finding` into the v1 JSON schema."""
    triage_dict: dict[str, Any] = {
        "status": finding.triage.status.value,
        "verdict": finding.triage.verdict.value if finding.triage.verdict else None,
        "confidence": finding.triage.confidence,
        "severity_adjustment": (
            finding.triage.severity_adjustment.value if finding.triage.severity_adjustment else None
        ),
        "rationale": finding.triage.rationale,
        "remediation": finding.triage.remediation,
        "model_id": finding.triage.model_id,
        "schema_ok": finding.triage.schema_ok,
    }
    return {
        "schema_version": finding.schema_version,
        "fingerprint": finding.fingerprint,
        "rule_id": finding.rule_id,
        "title": finding.title,
        "severity": finding.severity.value,
        "cwe": finding.cwe,
        "owasp": finding.owasp,
        "exposure": finding.exposure,
        "language": finding.language,
        "location": {
            "file": finding.location.file,
            "start_line": finding.location.start_line,
            "end_line": finding.location.end_line,
            "start_col": finding.location.start_col,
            "end_col": finding.location.end_col,
        },
        "evidence": [_evidence_to_dict(e) for e in finding.evidence],
        "message": finding.message,
        "triage": triage_dict,
        "metadata": {
            "semgrep_version": finding.metadata.semgrep_version,
            "scanned_at": finding.metadata.scanned_at,
            "repo_id": finding.metadata.repo_id,
            "source": finding.metadata.source,
        },
    }


def render_json(result: ScanResult) -> str:
    """Render `ScanResult` as formatted, deterministic JSON."""
    payload: dict[str, Any] = {
        "schema_version": result.schema_version,
        "tool": {"name": result.tool_name, "version": result.tool_version},
        "run": {
            "started_at": result.run.started_at,
            "duration_ms": result.run.duration_ms,
            "target": result.run.target,
            "mode": result.run.mode.value,
            "semgrep_version": result.run.semgrep_version,
            "llm_model": result.run.llm_model,
            "budget": {
                "tokens_used": result.run.budget.tokens_used,
                "cost_usd": result.run.budget.cost_usd,
                "exceeded": result.run.budget.exceeded,
            },
        },
        "summary": {
            "total": result.summary.total,
            "by_severity": result.summary.by_severity,
            "by_verdict": result.summary.by_verdict,
        },
        "findings": [finding_to_dict(f) for f in result.findings],
        "warnings": result.warnings,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
