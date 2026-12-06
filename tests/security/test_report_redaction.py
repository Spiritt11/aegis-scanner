"""Every report format redacts every free-text field in one place (`render_report`)."""

from __future__ import annotations

import json

import pytest

from aegis.domain.enums import ReportFormat, ScanMode, Severity, TriageStatus, Verdict
from aegis.domain.models import (
    Evidence,
    Finding,
    FindingMetadata,
    Location,
    RunMetadata,
    ScanResult,
    ScanSummary,
    TriageVerdict,
)
from aegis.reporting import render_report
from aegis.reporting.json_report import render_json
from aegis.reporting.markdown import render_markdown
from aegis.reporting.sarif import render_sarif

pytestmark = pytest.mark.security

# One distinct fake secret per free-text field, so a leak names the field that leaked.
_SECRETS = {
    "title": "sk-ant-titlesecret1234567890",
    "message": "sk-ant-messagesecret1234567890",
    "snippet": "sk-ant-snippetsecret1234567890",
    "triage_snippet": "sk-ant-triageevidence1234567890",
    "rationale": "sk-ant-rationalesecret1234567890",
    "remediation": "sk-ant-remediationsecret1234567890",
    "warning": "sk-ant-warningsecret1234567890",
    "fp_rationale": "sk-ant-fprationale1234567890",
}


def _meta() -> FindingMetadata:
    return FindingMetadata("1.90.0", "2026-01-01T00:00:00Z", "sha256:repo")


def _finding(
    fingerprint: str,
    *,
    severity: Severity,
    title: str,
    message: str,
    snippet: str,
    triage: TriageVerdict,
) -> Finding:
    return Finding(
        fingerprint=fingerprint,
        rule_id=f"py.{fingerprint}",
        title=title,
        severity=severity,
        language="python",
        location=Location("app.py", 3, 3),
        message=message,
        evidence=(Evidence(kind="match", file="app.py", lines="3", snippet=snippet),),
        metadata=_meta(),
        triage=triage,
    )


def _result(*, title_padding: str = "") -> ScanResult:
    secrets = _SECRETS
    true_positive = _finding(
        "tp",
        severity=Severity.MEDIUM,
        title=f"{title_padding}Leaked {secrets['title']}",
        message=f"Key {secrets['message']} in source",
        snippet=f"token = '{secrets['snippet']}'",
        triage=TriageVerdict(
            status=TriageStatus.TRIAGED,
            verdict=Verdict.TRUE_POSITIVE,
            confidence=0.9,
            rationale=f"Real key {secrets['rationale']}",
            remediation=f"Rotate {secrets['remediation']}",
            evidence=(
                Evidence(
                    kind="source", file="app.py", lines="3", snippet=secrets["triage_snippet"]
                ),
            ),
            model_id="gpt-4o-mini",
            schema_ok=True,
        ),
    )
    false_positive = _finding(
        "fp",
        severity=Severity.LOW,
        title="Test fixture",
        message="Fixture value",
        snippet="x = 1",
        triage=TriageVerdict(
            status=TriageStatus.TRIAGED,
            verdict=Verdict.FALSE_POSITIVE,
            confidence=0.9,
            rationale=f"Dummy {secrets['fp_rationale']}",
            remediation=f"None {secrets['fp_rationale']}",
            model_id="gpt-4o-mini",
            schema_ok=True,
        ),
    )
    return ScanResult(
        run=RunMetadata("2026-01-01T00:00:00Z", 5, "src", ScanMode.ONLINE, "1.90.0"),
        summary=ScanSummary(
            total=2,
            by_severity={"medium": 1, "low": 1},
            by_verdict={"true_positive": 1, "false_positive": 1},
        ),
        findings=[true_positive, false_positive],
        warnings=[f"LLM client failed with {secrets['warning']}"],
    )


@pytest.mark.parametrize("include_false_positives", [False, True])
@pytest.mark.parametrize("fmt", list(ReportFormat))
def test_no_format_leaks_a_secret_from_any_free_text_field(
    fmt: ReportFormat, include_false_positives: bool
) -> None:
    rendered = render_report(_result(), fmt, include_false_positives=include_false_positives)

    leaked = {name for name, secret in _SECRETS.items() if secret in rendered}
    assert not leaked, f"{fmt.value}: unredacted fields {sorted(leaked)}"
    # Markdown escapes the brackets, so look for the marker name only.
    assert "REDACTED:ANTHROPIC_KEY" in rendered  # redaction ran, text was not simply dropped


def test_json_report_redacts_title_warnings_and_triage_text() -> None:
    parsed = json.loads(render_report(_result(), ReportFormat.JSON))
    finding = parsed["findings"][0]
    assert "[REDACTED:ANTHROPIC_KEY]" in finding["title"]
    assert "[REDACTED:ANTHROPIC_KEY]" in finding["message"]
    assert "[REDACTED:ANTHROPIC_KEY]" in finding["evidence"][0]["snippet"]
    assert "[REDACTED:ANTHROPIC_KEY]" in finding["triage"]["rationale"]
    assert "[REDACTED:ANTHROPIC_KEY]" in finding["triage"]["remediation"]
    assert "[REDACTED:ANTHROPIC_KEY]" in parsed["warnings"][0]


def test_sarif_report_redacts_rule_name_and_description() -> None:
    sarif = json.loads(render_report(_result(), ReportFormat.SARIF))
    rule = next(r for r in sarif["runs"][0]["tool"]["driver"]["rules"] if r["id"] == "py.tp")
    assert "sk-ant-" not in rule["name"]
    assert "sk-ant-" not in rule["shortDescription"]["text"]


def test_markdown_redacts_before_truncating_long_titles() -> None:
    # `_short_text` clips titles at 100 chars: cutting first would leave `sk-ant-titlesec`,
    # too short for the key pattern, and leak the prefix of the secret.
    padding = "x" * (100 - len("Leaked ") - 10)
    md = render_report(_result(title_padding=padding), ReportFormat.MD)
    assert "sk-ant-" not in md
    assert "titlesec" not in md


def test_redact_result_returns_a_copy_and_leaves_the_input_untouched() -> None:
    from aegis.reporting.redaction import redact_result

    original = _result()
    redacted = redact_result(original)

    assert redacted is not original
    assert original.findings[0].message == f"Key {_SECRETS['message']} in source"
    assert original.warnings == [f"LLM client failed with {_SECRETS['warning']}"]
    assert _SECRETS["message"] not in redacted.findings[0].message
    assert redacted.findings[0].fingerprint == original.findings[0].fingerprint
    assert redacted.findings[0].severity is original.findings[0].severity


def test_report_without_secrets_is_byte_identical_to_the_raw_renderers() -> None:
    clean = _result()
    for finding in clean.findings:
        finding.title = "Clean title"
        finding.message = "Clean message"
        finding.evidence = (Evidence("match", "app.py", "3", "x = 1"),)
        finding.triage = TriageVerdict(
            status=TriageStatus.TRIAGED,
            verdict=Verdict.TRUE_POSITIVE,
            confidence=0.9,
            rationale="Clean rationale",
            remediation="Clean remediation",
            model_id="gpt-4o-mini",
            schema_ok=True,
        )
    clean.warnings = ["Clean warning"]

    assert render_report(clean, ReportFormat.JSON) == render_json(clean)
    assert render_report(clean, ReportFormat.SARIF) == render_sarif(clean)
    assert render_report(clean, ReportFormat.MD) == render_markdown(clean)
    assert render_report(clean, ReportFormat.MD, include_false_positives=True) == render_markdown(
        clean, include_false_positives=True
    )
