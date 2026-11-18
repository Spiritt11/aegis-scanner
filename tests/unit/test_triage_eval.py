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

    @staticmethod
    def _prompt_file(user: str) -> str:
        for line in user.splitlines():
            if line.startswith("- file: "):
                return line.removeprefix("- file: ").rsplit(":", 1)[0]
        return "unknown.py"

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
                    [{"file": self._prompt_file(user), "lines": "1", "kind": "source"}]
                    if self._cite_source
                    else []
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


def test_source_in_unrelated_file_does_not_confirm() -> None:
    from aegis.enrich.schemas import TriageEvidenceSchema
    from aegis.enrich.triage import _has_visible_source_evidence

    ctx = "1: x = request.args['q']\n2: run(x)"
    other = [TriageEvidenceSchema(file="lib/other.py", lines="1", kind="source")]
    same = [TriageEvidenceSchema(file="./app/views.py", lines="1", kind="source")]
    basename = [TriageEvidenceSchema(file="views.py", lines="1", kind="source")]
    lookalike = [TriageEvidenceSchema(file="app/oldviews.py", lines="1", kind="source")]
    same_suffix = [TriageEvidenceSchema(file="other/app/views.py", lines="1", kind="source")]
    assert not _has_visible_source_evidence(other, ctx, "app/views.py")
    assert _has_visible_source_evidence(same, ctx, "app/views.py")
    # Only the exact repository-relative path counts; suffix/basename may be another file.
    assert not _has_visible_source_evidence(basename, ctx, "app/views.py")
    assert not _has_visible_source_evidence(lookalike, ctx, "app/views.py")
    assert not _has_visible_source_evidence(same_suffix, ctx, "app/views.py")
    # Right file but a line that is not in the shown context.
    hidden = [TriageEvidenceSchema(file="app/views.py", lines="40", kind="source")]
    assert not _has_visible_source_evidence(hidden, ctx, "app/views.py")


def test_prompt_version_tracks_language_template_and_schema(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from aegis.enrich import triage as triage_mod

    en = triage_mod.triage_prompt_version("en")
    tr = triage_mod.triage_prompt_version("tr")
    assert en != tr
    assert en == triage_mod.triage_prompt_version("en")

    # Any change to the rendered user prompt (template / schema) changes the version.
    original = triage_mod.build_triage_prompts

    def _changed(*args: Any, **kwargs: Any) -> tuple[str, str]:
        system, user = original(*args, **kwargs)
        return system, user + "\nextra template line"

    triage_mod.triage_prompt_version.cache_clear()
    monkeypatch.setattr(triage_mod, "build_triage_prompts", _changed)
    try:
        assert triage_mod.triage_prompt_version("en") != en
    finally:
        monkeypatch.undo()
        triage_mod.triage_prompt_version.cache_clear()
    assert triage_mod.triage_prompt_version("en") == en


def test_load_cases_rejects_ambiguous_accepted_set(tmp_path: Path) -> None:
    data = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    case = data["cases"][0]
    case["accepted"] = ["true_positive", "uncertain", "false_positive"]
    data["cases"] = [case]
    path = tmp_path / "ambiguous.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ConfigError, match="true_positive"):
        load_cases(path)


def test_downgraded_true_positive_has_capped_confidence() -> None:
    cases = load_cases(CASES_PATH)
    client = _ScriptedLLM({}, default=("true_positive", 0.95), cite_source=False)
    report = asyncio.run(evaluate_cases(cases, client, budget=BudgetGuard(), min_confidence=0.6))
    assert all(r.verdict is Verdict.UNCERTAIN for r in report.results)
    assert all(r.confidence is not None and r.confidence <= 0.6 for r in report.results)


def test_eval_script_reports_write_failure_without_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import runpy

    script = Path(__file__).resolve().parents[2] / "scripts" / "triage_eval.py"
    module = runpy.run_path(str(script), run_name="triage_eval_script")
    blocker = tmp_path / "not_a_dir"
    blocker.write_text("x", encoding="utf-8")
    code = module["write_report"](blocker / "report.md", "| tablo |")
    out = capsys.readouterr()
    assert code == 2
    assert "Rapor yazılamadı" in out.err
    assert "| tablo |" in out.out  # results are not lost
    assert module["write_report"](tmp_path / "ok" / "r.md", "ok") == 0


class _EvidenceLLM:
    """Answers true_positive citing only the given evidence (no `source` unless provided)."""

    model_id = "fake-model"

    def __init__(self, evidence: list[dict[str, str]]) -> None:
        self._evidence = evidence

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 4096
    ) -> LLMResult:
        raw = json.dumps(
            {
                "verdict": "true_positive",
                "confidence": 0.9,
                "severity_adjustment": "keep",
                "rationale": "scripted",
                "evidence": self._evidence,
            }
        )
        return LLMResult(raw_text=raw, tokens_used=10, cost_usd=0.0)


def _finding(cwe: str | None, *, line: int = 3) -> Any:
    from aegis.domain.enums import Severity
    from aegis.domain.models import Finding, FindingMetadata, Location

    return Finding(
        fingerprint="sha256:debug",
        rule_id="python.flask.security.audit.debug-enabled.debug-enabled",
        title="debug",
        severity=Severity.MEDIUM,
        language="python",
        location=Location(file="web/server.py", start_line=line, end_line=line),
        message="debug=True",
        metadata=FindingMetadata(semgrep_version="1", scanned_at="t", repo_id="r"),
        cwe=cwe,
    )


_DEBUG_CTX = "1: from flask import Flask\n2: app = Flask(__name__)\n3: app.run(debug=True)"


def _triage_verdict(finding: Any, evidence: list[dict[str, str]]) -> Verdict:
    from aegis.enrich.triage import triage_finding

    outcome = asyncio.run(
        triage_finding(finding, _DEBUG_CTX, client=_EvidenceLLM(evidence), budget=BudgetGuard())
    )
    return outcome.verdict.verdict


@pytest.mark.parametrize("cwe", ["CWE-489: Active Debug Code", "cwe-215", "CWE-489"])
def test_debug_mode_true_positive_kept_when_flagged_line_is_cited(cwe: str) -> None:
    sink = [{"file": "web/server.py", "lines": "3", "kind": "sink"}]
    assert _triage_verdict(_finding(cwe), sink) is Verdict.TRUE_POSITIVE


@pytest.mark.parametrize(
    "evidence",
    [
        [],  # no evidence at all
        [{"file": "web/server.py", "lines": "1", "kind": "sink"}],  # not the flagged line
        [{"file": "other/server.py", "lines": "3", "kind": "sink"}],  # another file
        [{"file": "web/server.py", "lines": "40", "kind": "sink"}],  # line not in context
    ],
)
def test_debug_mode_without_flagged_line_evidence_is_downgraded(
    evidence: list[dict[str, str]],
) -> None:
    assert _triage_verdict(_finding("CWE-489"), evidence) is Verdict.UNCERTAIN


@pytest.mark.parametrize("cwe", [None, "CWE-942", "CWE-4890", "CWE-48"])
def test_flagged_line_alone_does_not_confirm_other_cwes(cwe: str | None) -> None:
    # Data-flow and other misconfiguration findings still need a visible `source`.
    sink = [{"file": "web/server.py", "lines": "3", "kind": "sink"}]
    assert _triage_verdict(_finding(cwe), sink) is Verdict.UNCERTAIN


def test_debug_mode_flagged_line_must_be_visible_in_context() -> None:
    # Finding points at a line the context does not show: the citation cannot be verified.
    sink = [{"file": "web/server.py", "lines": "9", "kind": "sink"}]
    assert _triage_verdict(_finding("CWE-489", line=9), sink) is Verdict.UNCERTAIN
