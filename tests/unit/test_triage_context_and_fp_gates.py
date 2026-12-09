"""D-P5: no LLM call without code context; a medium/low false_positive needs cited evidence."""

from __future__ import annotations

import asyncio
import json
from typing import Any

import pytest

from aegis.domain.enums import Severity, SeverityAdjustment, TriageStatus, Verdict
from aegis.domain.models import Finding, FindingMetadata, Location
from aegis.enrich import has_usable_context
from aegis.enrich.budget import BudgetGuard
from aegis.enrich.llm import LLMResult
from aegis.enrich.triage import TriageOutcome, build_triage_prompts, triage_finding

pytestmark = pytest.mark.unit

_FILE = "app/auth.py"
_CONTEXT = (
    "1: import hashlib\n"
    "2: \n"
    "3: token = escape(request.args['t'])\n"
    "4: digest = hashlib.md5(token).hexdigest()\n"
    "5: print(digest)"
)


class _CountingLLM:
    """Fake client with a fixed reply that counts how often it is asked."""

    model_id = "fake-model"

    def __init__(self, **reply: Any) -> None:
        body: dict[str, Any] = {
            "verdict": "false_positive",
            "confidence": 0.95,
            "severity_adjustment": "keep",
            "rationale": "The value is escaped on line 3.",
            "evidence": [{"file": _FILE, "lines": "3", "kind": "trace"}],
            "remediation": "",
        }
        body.update(reply)
        self._raw = json.dumps(body)
        self.calls = 0

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 4096
    ) -> LLMResult:
        self.calls += 1
        return LLMResult(raw_text=self._raw, tokens_used=10, cost_usd=0.0)


def _finding(severity: Severity = Severity.MEDIUM) -> Finding:
    return Finding(
        fingerprint=f"sha256:dp5-{severity.value}",
        rule_id="py.weak-hash",
        title="Weak hash",
        severity=severity,
        language="python",
        location=Location(file=_FILE, start_line=4, end_line=4),
        message="MD5 digest",
        metadata=FindingMetadata(semgrep_version="1.60.0", scanned_at="t", repo_id="r"),
        cwe="CWE-328",
    )


def _triage(
    severity: Severity, context: str, client: _CountingLLM | None = None, **reply: Any
) -> tuple[TriageOutcome, _CountingLLM]:
    llm = client or _CountingLLM(**reply)
    outcome = asyncio.run(
        triage_finding(
            _finding(severity),
            context,
            client=llm,
            budget=BudgetGuard(max_usd=0, max_tokens=0),
            min_confidence=0.6,
        )
    )
    return outcome, llm


# --- (a) empty context: no LLM call --------------------------------------------------------


@pytest.mark.parametrize(
    ("context", "usable"),
    [("", False), (" \n\t\n", False), ("1: x = 1", True), ("q = x", True)],
)
def test_has_usable_context(context: str, usable: bool) -> None:
    assert has_usable_context(context) is usable


@pytest.mark.parametrize("severity", [Severity.LOW, Severity.MEDIUM, Severity.HIGH])
@pytest.mark.parametrize("context", ["", " \n\t\n"])
def test_empty_context_is_unverified_without_an_llm_call(severity: Severity, context: str) -> None:
    budget = BudgetGuard(max_usd=0, max_tokens=1)  # any reservation attempt would be refused
    llm = _CountingLLM(verdict="true_positive")

    outcome = asyncio.run(
        triage_finding(_finding(severity), context, client=llm, budget=budget, min_confidence=0.6)
    )

    assert llm.calls == 0
    assert outcome.verdict.status is TriageStatus.UNVERIFIED
    assert outcome.verdict.verdict is None
    assert "LLM çağrılmadı" in outcome.verdict.rationale
    assert outcome.schema_ok is False  # the audit cache never reuses such a record
    assert outcome.verdict.schema_ok is False
    assert outcome.verdict.model_id == "fake-model"
    assert (outcome.tokens_used, outcome.cost_usd, outcome.prompt_hash) == (0, 0.0, "")
    assert (budget.tokens_used, budget.reserved_tokens, budget.exceeded) == (0, 0, False)


def test_a_one_line_context_still_reaches_the_llm() -> None:
    outcome, llm = _triage(Severity.MEDIUM, "1: x = 1", evidence=[])
    assert llm.calls == 1
    assert outcome.verdict.status is TriageStatus.TRIAGED


# --- (b) medium/low false_positive needs cited evidence ---------------------------------------

_NO_PROOF = [
    pytest.param([], id="no-evidence"),
    pytest.param([{"file": "app/other.py", "lines": "3", "kind": "trace"}], id="other-file"),
    pytest.param([{"file": "auth.py", "lines": "3", "kind": "trace"}], id="basename-only"),
    pytest.param([{"file": _FILE, "lines": "99", "kind": "trace"}], id="line-not-shown"),
    pytest.param([{"file": _FILE, "lines": "40-45", "kind": "match"}], id="span-not-shown"),
]


@pytest.mark.parametrize("severity", [Severity.LOW, Severity.MEDIUM])
@pytest.mark.parametrize("evidence", _NO_PROOF)
def test_unproven_false_positive_on_medium_or_low_becomes_uncertain(
    severity: Severity, evidence: list[dict[str, str]]
) -> None:
    outcome, llm = _triage(severity, _CONTEXT, evidence=evidence, severity_adjustment="lower")

    assert llm.calls == 1
    verdict = outcome.verdict
    assert verdict.verdict is Verdict.UNCERTAIN
    assert verdict.status is TriageStatus.TRIAGED
    assert "false_positive önerdi" in verdict.rationale
    assert verdict.rationale.endswith("The value is escaped on line 3.")  # model text is kept
    assert verdict.confidence is not None and verdict.confidence <= 0.6  # 0.95 must not ride along
    assert verdict.severity_adjustment is SeverityAdjustment.KEEP  # "lower" needs a final TP
    assert len(verdict.evidence) == len(evidence)  # the model's items stay on the record


@pytest.mark.parametrize("severity", [Severity.LOW, Severity.MEDIUM])
@pytest.mark.parametrize("kind", ["trace", "match", "sink", "source"])
def test_false_positive_citing_a_shown_line_of_the_file_is_kept(
    severity: Severity, kind: str
) -> None:
    outcome, _ = _triage(severity, _CONTEXT, evidence=[{"file": _FILE, "lines": "3", "kind": kind}])

    assert outcome.verdict.verdict is Verdict.FALSE_POSITIVE
    assert outcome.verdict.confidence == 0.95
    assert "false_positive önerdi" not in outcome.verdict.rationale


@pytest.mark.parametrize("lines", ["3", "2-4", "3, 99"])
def test_false_positive_evidence_line_formats_that_count(lines: str) -> None:
    # The path is normalized like the one a true_positive cites (a "./" prefix is fine).
    outcome, _ = _triage(
        Severity.MEDIUM, _CONTEXT, evidence=[{"file": "./app/auth.py", "lines": lines}]
    )
    assert outcome.verdict.verdict is Verdict.FALSE_POSITIVE


def test_one_valid_item_among_invalid_ones_is_enough() -> None:
    evidence = [
        {"file": "app/other.py", "lines": "3", "kind": "trace"},
        {"file": _FILE, "lines": "99", "kind": "trace"},
        {"file": _FILE, "lines": "3", "kind": "trace"},
    ]
    outcome, _ = _triage(Severity.MEDIUM, _CONTEXT, evidence=evidence)
    assert outcome.verdict.verdict is Verdict.FALSE_POSITIVE


def test_false_positive_is_uncertain_when_the_context_has_no_numbered_lines() -> None:
    # A citation can only be verified against numbered lines (`extract_context` always adds them).
    outcome, _ = _triage(Severity.MEDIUM, "token = escape(x)")
    assert outcome.verdict.verdict is Verdict.UNCERTAIN


def test_the_prompt_tells_the_model_a_false_positive_must_cite_a_line() -> None:
    system, _ = build_triage_prompts(_finding(), _CONTEXT)
    assert "false_positive ONLY with proof" in system
    assert "sanitizer, guard" in system


# --- high/critical behaviour is unchanged ----------------------------------------------------


@pytest.mark.parametrize("severity", [Severity.HIGH, Severity.CRITICAL])
@pytest.mark.parametrize("with_evidence", [True, False])
def test_severe_false_positive_is_still_uncertain_with_the_analyst_note(
    severity: Severity, with_evidence: bool
) -> None:
    evidence = [{"file": _FILE, "lines": "3", "kind": "trace"}] if with_evidence else []
    outcome, _ = _triage(severity, _CONTEXT, evidence=evidence, severity_adjustment="lower")

    verdict = outcome.verdict
    assert verdict.verdict is Verdict.UNCERTAIN
    assert "analist" in verdict.rationale  # the high/critical note, never the evidence note
    assert "bağlamda görünen bir satırı" not in verdict.rationale
    assert verdict.confidence is not None and verdict.confidence <= 0.6
    assert verdict.severity_adjustment is SeverityAdjustment.KEEP


@pytest.mark.parametrize("severity", [Severity.LOW, Severity.MEDIUM, Severity.HIGH])
def test_true_positive_and_uncertain_replies_are_not_touched_by_the_new_gate(
    severity: Severity,
) -> None:
    tp, _ = _triage(
        severity,
        _CONTEXT,
        verdict="true_positive",
        evidence=[{"file": _FILE, "lines": "3", "kind": "source"}],
    )
    unsure, _ = _triage(severity, _CONTEXT, verdict="uncertain", evidence=[])

    assert tp.verdict.verdict is Verdict.TRUE_POSITIVE
    assert unsure.verdict.verdict is Verdict.UNCERTAIN
    assert "false_positive önerdi" not in unsure.verdict.rationale
