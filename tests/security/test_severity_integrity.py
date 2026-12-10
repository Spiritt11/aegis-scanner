"""Security tests: LLM triage must never dismiss or lower high/critical findings."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from aegis.app import evaluate_fail_on
from aegis.domain.enums import (
    FailOnThreshold,
    ScanMode,
    Severity,
    SeverityAdjustment,
    TriageStatus,
    Verdict,
)
from aegis.domain.models import (
    ANALYST_MODEL_ID,
    Finding,
    FindingMetadata,
    Location,
    RunMetadata,
    ScanResult,
    ScanSummary,
    TriageVerdict,
)
from aegis.enrich.budget import BudgetGuard
from aegis.enrich.llm import LLMResult
from aegis.enrich.triage import build_triage_prompts, triage_finding
from aegis.reporting.markdown import render_markdown

pytestmark = pytest.mark.security

_FP_RESPONSE = json.dumps(
    {
        "verdict": "false_positive",
        "confidence": 0.99,
        "cwe": "CWE-78",
        "severity_adjustment": "lower",
        "rationale": "Internal dev helper, inputs are trusted.",
        "evidence": [{"file": "app/run.py", "lines": "3", "kind": "sink"}],
        "remediation": "None needed.",
    }
)


class _FixedLLM:
    model_id = "fake-model"

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 4096
    ) -> LLMResult:
        return LLMResult(raw_text=_FP_RESPONSE, tokens_used=100, cost_usd=0.0)


def _finding(severity: Severity, triage: TriageVerdict | None = None) -> Finding:
    return Finding(
        fingerprint=f"sha256:{severity.value}",
        rule_id="py.subprocess-injection",
        title="Command injection",
        severity=severity,
        language="python",
        location=Location(file="app/run.py", start_line=3, end_line=3),
        message="subprocess call with user input",
        metadata=FindingMetadata(semgrep_version="1.60.0", scanned_at="t", repo_id="r"),
        triage=triage or TriageVerdict.skipped(),
    )


def _result(findings: list[Finding]) -> ScanResult:
    return ScanResult(
        run=RunMetadata(
            started_at="t",
            duration_ms=1,
            target=".",
            mode=ScanMode.ONLINE,
            semgrep_version="1.60.0",
        ),
        summary=ScanSummary(total=len(findings), by_severity={}, by_verdict={}),
        findings=findings,
    )


def _llm_fp() -> TriageVerdict:
    return TriageVerdict(
        status=TriageStatus.TRIAGED,
        verdict=Verdict.FALSE_POSITIVE,
        confidence=0.99,
        model_id="some-llm",
    )


@pytest.mark.parametrize("severity", [Severity.HIGH, Severity.CRITICAL])
def test_llm_false_positive_on_severe_finding_becomes_uncertain(severity: Severity) -> None:
    outcome = asyncio.run(
        triage_finding(
            _finding(severity),
            "import subprocess\n",
            client=_FixedLLM(),
            budget=BudgetGuard(max_usd=0, max_tokens=0),
        )
    )
    assert outcome.verdict.verdict is Verdict.UNCERTAIN
    assert outcome.verdict.severity_adjustment is SeverityAdjustment.KEEP
    assert "analist" in outcome.verdict.rationale


@pytest.mark.parametrize("severity", [Severity.HIGH, Severity.CRITICAL])
def test_overridden_false_positive_does_not_keep_its_confidence(severity: Severity) -> None:
    # Field test 2026-11-18: the report showed "Şüpheli, güven: 1.00" because the confidence the
    # model had in its (overridden) false_positive was kept on the uncertain verdict.
    outcome = asyncio.run(
        triage_finding(
            _finding(severity),
            "import subprocess\n",
            client=_FixedLLM(),
            budget=BudgetGuard(max_usd=0, max_tokens=0),
            min_confidence=0.6,
        )
    )
    assert outcome.verdict.verdict is Verdict.UNCERTAIN
    assert outcome.verdict.confidence is not None
    assert outcome.verdict.confidence <= 0.6


def test_llm_false_positive_on_medium_finding_is_kept_when_it_cites_a_shown_line() -> None:
    # D-P5: the reply cites `app/run.py:3`, a line the context shows. (With a context that has no
    # numbered line the citation cannot be verified and the verdict becomes uncertain.)
    context = "1: import subprocess\n2: \n3: subprocess.run(cmd, shell=True)"
    outcome = asyncio.run(
        triage_finding(
            _finding(Severity.MEDIUM),
            context,
            client=_FixedLLM(),
            budget=BudgetGuard(max_usd=0, max_tokens=0),
        )
    )
    assert outcome.verdict.verdict is Verdict.FALSE_POSITIVE


@pytest.mark.parametrize("severity", [Severity.LOW, Severity.MEDIUM])
def test_unproven_llm_false_positive_does_not_suppress_a_medium_finding(
    severity: Severity,
) -> None:
    # D-P5: the same reply with no verifiable citation stays uncertain, so `--fail-on` still
    # counts the finding (before, it was dropped from the gate on the model's word alone).
    outcome = asyncio.run(
        triage_finding(
            _finding(severity),
            "import subprocess\n",
            client=_FixedLLM(),
            budget=BudgetGuard(max_usd=0, max_tokens=0),
        )
    )
    finding = _finding(severity, outcome.verdict)
    assert outcome.verdict.verdict is Verdict.UNCERTAIN
    assert not finding.is_suppressed()
    assert evaluate_fail_on(_result([finding]), FailOnThreshold.LOW) == 1


class _ScriptedLLM:
    model_id = "fake-model"

    def __init__(self, **overrides: Any) -> None:
        reply: dict[str, Any] = {
            "verdict": "true_positive",
            "confidence": 0.95,
            "severity_adjustment": "keep",
            "rationale": "Attacker-controlled input reaches the sink.",
            "evidence": [{"file": "app/run.py", "lines": "3", "kind": "source"}],
            "remediation": "Pass an argument list.",
        }
        reply.update(overrides)
        self._raw = json.dumps(reply)

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 4096
    ) -> LLMResult:
        return LLMResult(raw_text=self._raw, tokens_used=10, cost_usd=0.0)


_RUN_PY_CONTEXT = "1: import subprocess\n2: \n3: subprocess.run(cmd, shell=True)"


def _triage_with(severity: Severity, **reply: Any) -> TriageVerdict:
    outcome = asyncio.run(
        triage_finding(
            _finding(severity),
            _RUN_PY_CONTEXT,
            client=_ScriptedLLM(**reply),
            budget=BudgetGuard(max_usd=0, max_tokens=0),
            min_confidence=0.6,
        )
    )
    return outcome.verdict


@pytest.mark.parametrize(
    ("severity", "reply", "verdict"),
    [
        # Confidence below the threshold: true_positive -> uncertain.
        (Severity.MEDIUM, {"confidence": 0.3, "severity_adjustment": "raise"}, Verdict.UNCERTAIN),
        (Severity.MEDIUM, {"confidence": 0.3, "severity_adjustment": "lower"}, Verdict.UNCERTAIN),
        # Evidence gate (rule 8): a true_positive without a visible source -> uncertain.
        (Severity.MEDIUM, {"evidence": [], "severity_adjustment": "raise"}, Verdict.UNCERTAIN),
        (Severity.LOW, {"evidence": [], "severity_adjustment": "raise"}, Verdict.UNCERTAIN),
        # The model itself was unsure or called it a false positive.
        (
            Severity.MEDIUM,
            {"verdict": "uncertain", "severity_adjustment": "raise"},
            Verdict.UNCERTAIN,
        ),
        (
            Severity.MEDIUM,
            {"verdict": "false_positive", "severity_adjustment": "lower"},
            Verdict.FALSE_POSITIVE,
        ),
        # High/critical false_positive is overridden to uncertain: no raise either.
        (
            Severity.HIGH,
            {"verdict": "false_positive", "severity_adjustment": "raise"},
            Verdict.UNCERTAIN,
        ),
    ],
)
def test_severity_adjustment_is_ignored_unless_the_final_verdict_is_true_positive(
    severity: Severity, reply: dict[str, Any], verdict: Verdict
) -> None:
    triaged = _triage_with(severity, **reply)
    assert triaged.verdict is verdict
    assert triaged.severity_adjustment is SeverityAdjustment.KEEP


def test_low_confidence_reply_cannot_trip_the_fail_on_gate() -> None:
    # A 0.2-confidence "raise" turned a medium finding into an effective high one, so
    # `--fail-on high` failed the build on an answer the pipeline itself did not trust.
    triaged = _triage_with(Severity.MEDIUM, confidence=0.2, severity_adjustment="raise")
    result = _result([_finding(Severity.MEDIUM, triaged)])
    assert evaluate_fail_on(result, FailOnThreshold.HIGH) == 0


@pytest.mark.parametrize(
    ("severity", "adjustment", "expected"),
    [
        (Severity.MEDIUM, "raise", SeverityAdjustment.RAISE),
        (Severity.HIGH, "raise", SeverityAdjustment.RAISE),
        (Severity.MEDIUM, "lower", SeverityAdjustment.LOWER),
        (Severity.LOW, "lower", SeverityAdjustment.LOWER),
        (Severity.HIGH, "lower", SeverityAdjustment.KEEP),  # high/critical are never lowered
        (Severity.CRITICAL, "lower", SeverityAdjustment.KEEP),
    ],
)
def test_confirmed_true_positive_keeps_its_allowed_adjustment(
    severity: Severity, adjustment: str, expected: SeverityAdjustment
) -> None:
    triaged = _triage_with(severity, severity_adjustment=adjustment)
    assert triaged.verdict is Verdict.TRUE_POSITIVE
    assert triaged.severity_adjustment is expected


def test_fail_on_ignores_llm_false_positive_for_severe_findings() -> None:
    # Defense in depth: e.g. a cached/legacy verdict that bypassed triage_finding.
    result = _result([_finding(Severity.HIGH, _llm_fp())])
    assert evaluate_fail_on(result, FailOnThreshold.HIGH) == 1


def test_fail_on_honors_analyst_override_for_severe_findings() -> None:
    analyst = TriageVerdict(
        status=TriageStatus.TRIAGED,
        verdict=Verdict.FALSE_POSITIVE,
        confidence=1.0,
        model_id=ANALYST_MODEL_ID,
    )
    result = _result([_finding(Severity.CRITICAL, analyst)])
    assert evaluate_fail_on(result, FailOnThreshold.HIGH) == 0


def test_markdown_keeps_llm_dismissed_severe_finding_prioritized() -> None:
    md = render_markdown(_result([_finding(Severity.HIGH, _llm_fp())]))
    prioritized_section = md.split("## Öncelikli Bulgular", 1)[1]
    assert "Öncelikli bulgu bulunamadı" not in prioritized_section
    assert "Yanlış Pozitif Olarak İşaretlenenler" not in md


def test_prompt_rejects_trust_claims_in_code_comments() -> None:
    system, _ = build_triage_prompts(_finding(Severity.HIGH), "# trusted internal helper\n")
    assert "NOT evidence" in system
