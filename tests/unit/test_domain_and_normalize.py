"""Unit tests for domain models, deterministic sorting, and Semgrep normalization."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis.detection.normalize import normalize_semgrep_results
from aegis.domain.enums import Severity, SeverityAdjustment, TriageStatus
from aegis.domain.models import (
    Finding,
    FindingMetadata,
    Location,
    TriageVerdict,
    compute_fingerprint,
)

pytestmark = pytest.mark.unit


def test_fingerprint_is_deterministic_across_whitespace() -> None:
    fp1 = compute_fingerprint("rule.sqli", "app/db.py", "  cursor.execute( f'SELECT {x}' ) ")
    fp2 = compute_fingerprint("rule.sqli", "app/db.py", "cursor.execute( f'SELECT {x}' )")
    assert fp1 == fp2
    assert fp1.startswith("sha256:")


def test_high_and_critical_never_lowered() -> None:
    meta = FindingMetadata(
        semgrep_version="1.60.0", scanned_at="2026-11-14T00:00:00Z", repo_id="r1"
    )
    high_finding = Finding(
        fingerprint="sha256:1",
        rule_id="r1",
        title="SQLi",
        severity=Severity.HIGH,
        language="python",
        location=Location(file="a.py", start_line=1, end_line=1),
        message="msg",
        metadata=meta,
        triage=TriageVerdict(
            status=TriageStatus.TRIAGED,
            severity_adjustment=SeverityAdjustment.LOWER,
        ),
    )
    med_finding = Finding(
        fingerprint="sha256:2",
        rule_id="r2",
        title="Weak hash",
        severity=Severity.MEDIUM,
        language="python",
        location=Location(file="a.py", start_line=2, end_line=2),
        message="msg",
        metadata=meta,
        triage=TriageVerdict(
            status=TriageStatus.TRIAGED,
            severity_adjustment=SeverityAdjustment.LOWER,
        ),
    )
    assert high_finding.effective_severity() is Severity.HIGH
    assert med_finding.effective_severity() is Severity.LOW


def test_normalize_semgrep_results_sorts_deterministically(tmp_path: Path) -> None:
    fixture = Path("tests/fixtures/semgrep/sample_findings.json")
    raw = json.loads(fixture.read_text(encoding="utf-8"))

    findings = normalize_semgrep_results(
        raw,
        semgrep_version="1.60.0",
        scanned_at="2026-11-14T00:00:00Z",
        repo_id="sha256:repo",
        root=tmp_path,
    )
    assert len(findings) == 2
    assert [f.location.file for f in findings] == ["app/auth.py", "app/db.py"]
    assert findings[0].severity is Severity.MEDIUM
    assert findings[1].severity is Severity.HIGH
    assert findings[1].cwe == "CWE-89"
    assert findings[1].triage.status is TriageStatus.SKIPPED
