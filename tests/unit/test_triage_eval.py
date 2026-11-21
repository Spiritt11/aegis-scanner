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
    for r in report.results:
        # Debug-mode cases name the missing flagged line; all others the missing source.
        expected = "işaretli satırı" if "debug" in r.case.case_id else "saldırgan kaynağı"
        assert expected in r.rationale, r.case.case_id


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


_DEBUG_RULE = "python.flask.security.audit.debug-enabled.debug-enabled"


def _finding(cwe: str | None, *, line: int = 3, rule_id: str = _DEBUG_RULE) -> Any:
    from aegis.domain.enums import Severity
    from aegis.domain.models import Finding, FindingMetadata, Location

    return Finding(
        fingerprint="sha256:debug",
        rule_id=rule_id,
        title="debug",
        severity=Severity.MEDIUM,
        language="python",
        location=Location(file="web/server.py", start_line=line, end_line=line),
        message="debug=True",
        metadata=FindingMetadata(semgrep_version="1", scanned_at="t", repo_id="r"),
        cwe=cwe,
    )


_DEBUG_CTX = "1: from flask import Flask\n2: app = Flask(__name__)\n3: app.run(debug=True)"


def _triage(finding: Any, evidence: list[dict[str, str]]) -> Any:
    from aegis.enrich.triage import triage_finding

    outcome = asyncio.run(
        triage_finding(finding, _DEBUG_CTX, client=_EvidenceLLM(evidence), budget=BudgetGuard())
    )
    return outcome.verdict


def _triage_verdict(finding: Any, evidence: list[dict[str, str]]) -> Verdict:
    verdict: Verdict = _triage(finding, evidence).verdict
    return verdict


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


# Flagged line 3 lies strictly inside each span, so a literal-number match would miss it.
@pytest.mark.parametrize("lines", ["2-4", "1 - 5", "5-1", "1, 2-4"])
def test_debug_mode_span_covering_flagged_line_is_accepted(lines: str) -> None:
    sink = [{"file": "web/server.py", "lines": lines, "kind": "sink"}]
    assert _triage_verdict(_finding("CWE-489"), sink) is Verdict.TRUE_POSITIVE


@pytest.mark.parametrize("lines", ["1-2", "4-9", "30-40"])
def test_debug_mode_span_missing_flagged_line_is_downgraded(lines: str) -> None:
    sink = [{"file": "web/server.py", "lines": lines, "kind": "sink"}]
    assert _triage_verdict(_finding("CWE-489"), sink) is Verdict.UNCERTAIN


@pytest.mark.parametrize(
    "rule_id",
    [
        "python.lang.audit.print-leftover.print-leftover",  # CWE-489 but not a debug-mode rule
        "python.lang.audit.debugger-import.pdb-usage",  # "debug" only in a parent segment
        "python.flask.security.audit.nodebugx.nodebugx",  # "debug" not a separate token
    ],
)
def test_debug_cwe_on_other_rule_still_needs_source(rule_id: str) -> None:
    sink = [{"file": "web/server.py", "lines": "3", "kind": "sink"}]
    result = _triage(_finding("CWE-489", rule_id=rule_id), sink)
    assert result.verdict is Verdict.UNCERTAIN
    assert "saldırgan kaynağı" in result.rationale


def test_debug_mode_downgrade_note_names_missing_flagged_line() -> None:
    result = _triage(_finding("CWE-489"), [])
    assert result.verdict is Verdict.UNCERTAIN
    assert "işaretli satırı" in result.rationale
    assert "saldırgan kaynağı" not in result.rationale


# --- Hardcoded credentials: the flagged line is the exposure (PyGoat online run, 2026-11-18) ---
_CRED_CTX_RULES = [
    ("CWE-798: Use of Hard-coded Credentials", "aegis.python.django.hardcoded-secret-key"),
    ("CWE-798", "python.lang.security.audit.detected-aws-access-key-id-value"),
    ("CWE-259", "python.lang.x.hardcoded-password"),
    ("CWE-321", "python.lang.x.hardcoded-crypto-key"),
    # Registry rules that label hardcoded secrets with other CWEs need a name segment too.
    (
        "CWE-489: Active Debug Code",
        "python.flask.security.audit.app-run-param-config.avoid_hardcoded_config_SECRET_KEY",
    ),
    (
        "CWE-522: Insufficiently Protected Credentials",
        "python.jwt.security.jwt-hardcode.jwt-python-hardcoded-secret",
    ),
]


@pytest.mark.parametrize(("cwe", "rule_id"), _CRED_CTX_RULES)
def test_hardcoded_credential_kept_when_flagged_line_is_cited(cwe: str, rule_id: str) -> None:
    sink = [{"file": "web/server.py", "lines": "3", "kind": "sink"}]
    assert _triage_verdict(_finding(cwe, rule_id=rule_id), sink) is Verdict.TRUE_POSITIVE


@pytest.mark.parametrize(
    ("cwe", "rule_id"),
    [
        ("CWE-522", "python.jwt.security.jwt-none-alg.jwt-python-none-alg"),  # no name segment
        ("CWE-489", "python.lang.x.secretary-info.secretary-info"),  # "secret" inside a word
        ("CWE-489", "python.lang.x.hardcodedx.hardcodedx"),  # not a separate segment
        ("CWE-7980", "python.lang.x.hardcoded-key"),  # other CWE number
    ],
)
def test_credential_exception_is_narrow(cwe: str, rule_id: str) -> None:
    sink = [{"file": "web/server.py", "lines": "3", "kind": "sink"}]
    result = _triage(_finding(cwe, rule_id=rule_id), sink)
    assert result.verdict is Verdict.UNCERTAIN
    assert "saldırgan kaynağı" in result.rationale


def test_hardcoded_credential_without_flagged_line_gets_its_own_note() -> None:
    result = _triage(_finding("CWE-798", rule_id="python.lang.x.hardcoded-key"), [])
    assert result.verdict is Verdict.UNCERTAIN
    assert "kimlik bilgisi" in result.rationale
    assert "saldırgan kaynağı" not in result.rationale


# --- Insecure settings: the flagged line is the exposure (DVPWA online run, 2026-11-19) ---
_SETTING_RULES = [
    (
        "CWE-1004: Sensitive Cookie Without 'HttpOnly' Flag",
        "aegis.python.aiohttp.session-cookie-not-httponly",
    ),
    (
        "CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
        "python.flask.security.audit.secure-set-cookie.secure-set-cookie",
    ),
    # Bundled Flask/werkzeug rule (Vulpy benchmark): same CWE as the registry rule.
    (
        "CWE-614: Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
        "aegis.python.flask.insecure-set-cookie",
    ),
    (
        "CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
        "python.lang.security.audit.md5-used-as-password.md5-used-as-password",
    ),
    ("CWE-916", "python.lang.x.weak-password-hash"),
    (
        "CWE-79: Improper Neutralization of Input During Web Page Generation",
        "aegis.python.aiohttp.jinja2-autoescape-disabled",
    ),
    # Registry Jinja2 autoescape rules may carry CWE-116 instead (PR #12 review).
    (
        "CWE-116: Improper Encoding or Escaping of Output",
        "python.jinja2.security.audit.autoescape-disabled-false.incorrect-autoescape-disabled",
    ),
]


@pytest.mark.parametrize(("cwe", "rule_id"), _SETTING_RULES)
def test_insecure_setting_kept_when_flagged_line_is_cited(cwe: str, rule_id: str) -> None:
    sink = [{"file": "web/server.py", "lines": "3", "kind": "sink"}]
    assert _triage_verdict(_finding(cwe, rule_id=rule_id), sink) is Verdict.TRUE_POSITIVE


@pytest.mark.parametrize(
    ("cwe", "rule_id"),
    [
        # Data-flow XSS still needs a source: CWE-79 alone is not a setting.
        ("CWE-79", "python.flask.security.injection.reflected-xss.reflected-xss"),
        # A weak hash that is not about passwords (ETags, cache keys) still needs a source.
        ("CWE-327", "python.lang.security.audit.insecure-hash-algorithm-md5"),
        ("CWE-1004", "python.lang.x.cookiejar-load.cookiejar-load"),  # "cookie" inside a word
        ("CWE-614", "python.lang.x.cookies.cookies"),  # not the exact segment
        ("CWE-790", "python.lang.x.autoescape-off"),  # other CWE number
    ],
)
def test_insecure_setting_exception_is_narrow(cwe: str, rule_id: str) -> None:
    sink = [{"file": "web/server.py", "lines": "3", "kind": "sink"}]
    result = _triage(_finding(cwe, rule_id=rule_id), sink)
    assert result.verdict is Verdict.UNCERTAIN
    assert "saldırgan kaynağı" in result.rationale


def test_insecure_setting_without_flagged_line_gets_its_own_note() -> None:
    rule = "aegis.python.aiohttp.jinja2-autoescape-disabled"
    result = _triage(_finding("CWE-79", rule_id=rule), [])
    assert result.verdict is Verdict.UNCERTAIN
    assert "ayar" in result.rationale
    assert "saldırgan kaynağı" not in result.rationale


# --- Rule metadata `aegis_exposure: flagged-line` (vulpy online run, 2026-11-21) -------------
# Rule 8 downgraded 10x SQL-trace logging, /tmp, cleartext-HTTP and weak-random findings that the
# LLM had confirmed: the flagged line *is* the exposure. Bundled rules now say so explicitly
# instead of the CWE + rule-name heuristics (the 4th instance of this class).
def _exposed(cwe: str, rule_id: str, exposure: str | None) -> Any:
    import dataclasses

    return dataclasses.replace(_finding(cwe, rule_id=rule_id), exposure=exposure)


_TRACE_RULE = "aegis.python.sqlite.trace-callback-logs-queries"


def test_flagged_line_exposure_metadata_keeps_a_cited_true_positive() -> None:
    sink = [{"file": "web/server.py", "lines": "3", "kind": "sink"}]
    finding = _exposed("CWE-532: Insertion of Sensitive Information", _TRACE_RULE, "flagged-line")
    assert _triage_verdict(finding, sink) is Verdict.TRUE_POSITIVE


def test_without_exposure_metadata_the_same_finding_still_needs_a_source() -> None:
    sink = [{"file": "web/server.py", "lines": "3", "kind": "sink"}]
    result = _triage(_exposed("CWE-532", _TRACE_RULE, None), sink)
    assert result.verdict is Verdict.UNCERTAIN
    assert "saldırgan kaynağı" in result.rationale


def test_exposure_metadata_still_requires_the_flagged_line() -> None:
    result = _triage(_exposed("CWE-532", _TRACE_RULE, "flagged-line"), [])
    assert result.verdict is Verdict.UNCERTAIN
    assert "işaretli satırı" in result.rationale


def test_prompt_states_the_exposure_only_when_set() -> None:
    from aegis.enrich.triage import build_triage_prompts

    _, with_flag = build_triage_prompts(
        _exposed("CWE-532", _TRACE_RULE, "flagged-line"), _DEBUG_CTX
    )
    _, without = build_triage_prompts(_exposed("CWE-532", _TRACE_RULE, None), _DEBUG_CTX)
    assert "- exposure: flagged-line" in with_flag
    assert "exposure" not in without
    # Trusted header, not inside the untrusted code block.
    assert with_flag.index("- exposure:") < with_flag.index("<untrusted_code>")


def test_cleartext_http_is_an_insecure_setting() -> None:
    sink = [{"file": "web/server.py", "lines": "3", "kind": "sink"}]
    rule = "python.lang.security.audit.insecure-transport.requests.request-with-http"
    finding = _finding("CWE-319: Cleartext Transmission of Sensitive Information", rule_id=rule)
    assert _triage_verdict(finding, sink) is Verdict.TRUE_POSITIVE


def test_version_probe_renders_the_exposure_line() -> None:
    # The prompt version hashes a probe rendering; it must include the conditional exposure line,
    # or a change to that line's template would not invalidate cached verdicts.
    from aegis.enrich.triage import _VERSION_PROBE, build_triage_prompts

    _, user = build_triage_prompts(_VERSION_PROBE, "1: probe", ["probe"], runtime_info="probe")
    assert "- exposure: flagged-line" in user


@pytest.mark.parametrize(
    ("cwe", "rule_id", "note"),
    [
        ("CWE-798", "aegis.python.django.hardcoded-secret-key", "kimlik bilgisi"),
        ("CWE-614", "aegis.python.flask.insecure-set-cookie", "güvensiz ayar"),
        ("CWE-532", _TRACE_RULE, "işaretli satırı"),
    ],
)
def test_flagged_rules_keep_their_specific_downgrade_note(
    cwe: str, rule_id: str, note: str
) -> None:
    result = _triage(_exposed(cwe, rule_id, "flagged-line"), [])
    assert result.verdict is Verdict.UNCERTAIN
    assert note in result.rationale
