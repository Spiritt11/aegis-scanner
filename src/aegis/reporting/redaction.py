"""One redaction pass over a `ScanResult`, applied before any report renderer runs.

Redacting here instead of inside each renderer means a new format or a new field cannot
forget it, and text is masked *before* a renderer clips it (a cut can hide a token prefix).
"""

from __future__ import annotations

from dataclasses import replace

from aegis.domain.models import Evidence, Finding, ScanResult, TriageVerdict
from aegis.domain.redact import redact


def _redact_evidence(evidence: tuple[Evidence, ...]) -> tuple[Evidence, ...]:
    return tuple(replace(ev, snippet=redact(ev.snippet)) for ev in evidence)


def _redact_triage(triage: TriageVerdict) -> TriageVerdict:
    return replace(
        triage,
        rationale=redact(triage.rationale),
        remediation=redact(triage.remediation),
        evidence=_redact_evidence(triage.evidence),
    )


def _redact_finding(finding: Finding) -> Finding:
    return replace(
        finding,
        title=redact(finding.title),
        message=redact(finding.message),
        evidence=_redact_evidence(finding.evidence),
        triage=_redact_triage(finding.triage),
    )


def redact_result(result: ScanResult) -> ScanResult:
    """Return a copy of `result` with every free-text field passed through `redact()`.

    Covers titles, messages, evidence snippets, triage rationale/remediation and warnings.
    Identifiers (fingerprint, rule id, paths) are left alone, so a result without secrets
    renders byte-for-byte as before. The input is not modified.
    """
    return replace(
        result,
        findings=[_redact_finding(f) for f in result.findings],
        warnings=[redact(w) for w in result.warnings],
    )
