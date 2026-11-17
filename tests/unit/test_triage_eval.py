"""Unit tests for the triage evaluation harness (fake LLM, no network)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest

from aegis.app.triage_eval import (
    EvalReport,
    evaluate_cases,
    load_cases,
    render_comparison_markdown,
)
from aegis.domain.enums import Verdict
from aegis.domain.errors import ConfigError
from aegis.enrich.budget import BudgetGuard
from aegis.enrich.llm import LLMResult

pytestmark = pytest.mark.unit

CASES_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "triage_eval" / "cases.json"


class _ScriptedLLM:
    """Returns a fixed verdict per case, keyed by the flagged file path in the prompt."""

    model_id = "fake-model"

    def __init__(
        self,
        by_file: dict[str, tuple[str, float]],
        default: tuple[str, float],
        *,
        cite_source: bool = True,
    ) -> None:
        self._by_file = by_file
        self._default = default
        self._cite_source = cite_source
        self.prompts: list[str] = []

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 4096
    ) -> LLMResult:
        self.prompts.append(user)
        verdict, conf = self._default
        for marker, answer in self._by_file.items():
            if f"- file: {marker}:" in user:
                verdict, conf = answer
        raw = json.dumps(
            {
                "verdict": verdict,
                "confidence": conf,
                "severity_adjustment": "keep",
                "rationale": "scripted",
                "evidence": (
                    [{"file": "x.py", "lines": "1", "kind": "source"}] if self._cite_source else []
                ),
                "remediation": "",
            }
        )
        return LLMResult(raw_text=raw, tokens_used=10, cost_usd=0.0)


def test_bundled_cases_are_valid_and_balanced() -> None:
    cases = load_cases(CASES_PATH)
    assert len(cases) >= 10
    tp = sum(c.expects_true_positive for c in cases)
    # Both classes must be represented so neither "always TP" nor "always uncertain" can win.
    assert 0 < tp < len(cases)
    for case in cases:
        lines = case.code.splitlines()
        assert 1 <= case.line <= len(lines), case.case_id
        # The finding line must be the flagged sink itself, not a neighbouring line.
        assert case.sink, case.case_id
        assert case.sink in lines[case.line - 1], case.case_id


def test_load_cases_rejects_line_not_on_sink(tmp_path: Path) -> None:
    data = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    case = data["cases"][0]
    case["line"] = case["line"] - 1
    data["cases"] = [case]
    path = tmp_path / "bad_line.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="sink"):
        load_cases(path)


def test_true_positive_without_source_evidence_is_downgraded() -> None:
    cases = load_cases(CASES_PATH)
    client = _ScriptedLLM({}, default=("true_positive", 0.95), cite_source=False)
    report = asyncio.run(evaluate_cases(cases, client, budget=BudgetGuard()))
    assert all(r.verdict is Verdict.UNCERTAIN for r in report.results)
    assert all("saldırgan kaynağı" in r.rationale for r in report.results)


def test_turkish_lang_reaches_prompt() -> None:
    cases = load_cases(CASES_PATH)[:1]
    client = _ScriptedLLM({}, default=("uncertain", 0.5))
    asyncio.run(evaluate_cases(cases, client, budget=BudgetGuard(), lang="tr"))
    assert "Turkish" in client.prompts[0]


def test_always_true_positive_model_fails_non_exploitable_cases() -> None:
    cases = load_cases(CASES_PATH)
    client = _ScriptedLLM({}, default=("true_positive", 0.95))
    report = asyncio.run(evaluate_cases(cases, client, budget=BudgetGuard()))
    tp_passed, tp_total = report.true_positive_score
    ne_passed, ne_total = report.non_exploitable_score
    assert tp_passed == tp_total
    assert ne_passed == 0
    assert report.passed == tp_total < report.total


def test_always_uncertain_model_fails_real_vulnerabilities() -> None:
    cases = load_cases(CASES_PATH)
    client = _ScriptedLLM({}, default=("uncertain", 0.5))
    report = asyncio.run(evaluate_cases(cases, client, budget=BudgetGuard()))
    assert report.true_positive_score[0] == 0
    assert report.non_exploitable_score[0] == report.non_exploitable_score[1]


def test_scoring_uses_final_verdict_after_policies() -> None:
    cases = load_cases(CASES_PATH)
    # Low confidence TP is downgraded to uncertain by min_confidence → fails TP cases.
    client = _ScriptedLLM({}, default=("true_positive", 0.3))
    report = asyncio.run(evaluate_cases(cases, client, budget=BudgetGuard(), min_confidence=0.6))
    assert all(r.verdict is Verdict.UNCERTAIN for r in report.results)
    assert report.true_positive_score[0] == 0


def test_prompts_use_numbered_context_like_real_scans() -> None:
    cases = load_cases(CASES_PATH)[:1]
    client = _ScriptedLLM({}, default=("uncertain", 0.5))
    asyncio.run(evaluate_cases(cases, client, budget=BudgetGuard()))
    assert "1: " in client.prompts[0]
    assert "<untrusted_code>" in client.prompts[0]


def test_budget_exhaustion_counts_as_unverified() -> None:
    cases = load_cases(CASES_PATH)
    client = _ScriptedLLM({}, default=("true_positive", 0.95))
    report = asyncio.run(
        evaluate_cases(cases, client, budget=BudgetGuard(max_usd=1.0, max_tokens=1))
    )
    assert report.unverified == report.total
    assert report.passed == 0


def test_render_comparison_markdown_lists_models_and_cases() -> None:
    cases = load_cases(CASES_PATH)
    good = _ScriptedLLM({}, default=("true_positive", 0.95))
    report = asyncio.run(evaluate_cases(cases, good, budget=BudgetGuard()))
    text = render_comparison_markdown([report])
    assert "`fake-model`" in text
    assert cases[0].case_id in text
    assert render_comparison_markdown([]).startswith("| Model |")
    assert isinstance(report, EvalReport)


@pytest.mark.parametrize(
    "payload",
    [
        "not json",
        json.dumps({"cases": []}),
        json.dumps({"cases": [{"id": "x"}]}),
        json.dumps({"cases": ["str"]}),
    ],
)
def test_load_cases_rejects_invalid_files(tmp_path: Path, payload: str) -> None:
    path = tmp_path / "cases.json"
    path.write_text(payload, encoding="utf-8")
    with pytest.raises(ConfigError):
        load_cases(path)


def test_load_cases_rejects_duplicate_ids(tmp_path: Path) -> None:
    data = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    data["cases"] = [data["cases"][0], data["cases"][0]]
    path = tmp_path / "dup.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="tekrarlanan"):
        load_cases(path)
