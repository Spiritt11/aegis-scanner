"""Triage quality evaluation: run labeled cases through `triage_finding` and score verdicts.

Cases are synthetic, labeled findings (rule + code context + accepted final verdicts). Scoring uses
the *final* verdict after all Aegis policies (min-confidence downgrade, severe-FP protection), so it
measures what users actually see in reports.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from pathlib import Path

from aegis.domain.enums import Severity, TriageStatus, Verdict
from aegis.domain.errors import ConfigError
from aegis.domain.models import Finding, FindingMetadata, Location
from aegis.enrich.budget import BudgetGuard
from aegis.enrich.llm import LLMClient
from aegis.enrich.triage import triage_finding


@dataclass(frozen=True)
class EvalCase:
    """One labeled triage case."""

    case_id: str
    rule_id: str
    severity: Severity
    cwe: str | None
    message: str
    file: str
    line: int
    code: str
    accepted: frozenset[Verdict]
    sink: str = ""
    note: str = ""

    @property
    def expects_true_positive(self) -> bool:
        return Verdict.TRUE_POSITIVE in self.accepted


@dataclass(frozen=True)
class CaseResult:
    """Outcome of one case: final verdict (None when unverified) and whether it was accepted."""

    case: EvalCase
    verdict: Verdict | None
    confidence: float | None
    passed: bool
    rationale: str


@dataclass(frozen=True)
class EvalReport:
    """Aggregate result of an evaluation run for one model."""

    model_id: str
    results: tuple[CaseResult, ...]
    tokens_used: int
    cost_usd: float

    @property
    def total(self) -> int:
        return len(self.results)

    @property
    def passed(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def unverified(self) -> int:
        return sum(1 for r in self.results if r.verdict is None)

    def _subset_score(self, *, expects_tp: bool) -> tuple[int, int]:
        subset = [r for r in self.results if r.case.expects_true_positive is expects_tp]
        return sum(1 for r in subset if r.passed), len(subset)

    @property
    def true_positive_score(self) -> tuple[int, int]:
        """(passed, total) over cases whose correct answer is a real vulnerability."""
        return self._subset_score(expects_tp=True)

    @property
    def non_exploitable_score(self) -> tuple[int, int]:
        """(passed, total) over cases that must NOT be confirmed as real vulnerabilities."""
        return self._subset_score(expects_tp=False)


def _parse_case(raw: object, index: int) -> EvalCase:
    if not isinstance(raw, dict):
        raise ConfigError(f"Değerlendirme vakası #{index} bir JSON nesnesi değil.")
    try:
        accepted = frozenset(Verdict(v) for v in raw["accepted"])
        if not accepted:
            raise ValueError("accepted boş olamaz")
        if Verdict.TRUE_POSITIVE in accepted and len(accepted) > 1:
            # A case must be either a real vulnerability or not; accepting both is unscorable.
            raise ValueError("true_positive başka kararlarla birlikte kabul edilemez")
        return EvalCase(
            case_id=str(raw["id"]),
            rule_id=str(raw["rule_id"]),
            severity=Severity(raw["severity"]),
            cwe=str(raw["cwe"]) if raw.get("cwe") else None,
            message=str(raw["message"]),
            file=str(raw["file"]),
            line=int(raw["line"]),
            code=str(raw["code"]),
            accepted=accepted,
            sink=str(raw.get("sink", "")),
            note=str(raw.get("note", "")),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigError(f"Geçersiz değerlendirme vakası #{index}: {exc}") from exc


def _check_location(case: EvalCase) -> None:
    """The finding line must exist and, when a `sink` marker is given, contain it."""
    lines = case.code.splitlines()
    if not 1 <= case.line <= len(lines):
        raise ConfigError(f"{case.case_id}: line={case.line} kod aralığı dışında.")
    if case.sink and case.sink not in lines[case.line - 1]:
        raise ConfigError(f"{case.case_id}: line={case.line} satırı sink `{case.sink}` içermiyor.")


def load_cases(path: Path) -> list[EvalCase]:
    """Load and validate labeled cases from a JSON file (`{"cases": [...]}`)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ConfigError(f"Değerlendirme dosyası okunamadı: {path} ({exc})") from exc
    raw_cases = data.get("cases") if isinstance(data, dict) else None
    if not isinstance(raw_cases, list) or not raw_cases:
        raise ConfigError(f"Değerlendirme dosyasında `cases` listesi yok: {path}")
    cases = [_parse_case(raw, i) for i, raw in enumerate(raw_cases, start=1)]
    for case in cases:
        _check_location(case)
    ids = [c.case_id for c in cases]
    if len(set(ids)) != len(ids):
        raise ConfigError("Değerlendirme vakalarında tekrarlanan `id` var.")
    return cases


def _numbered(code: str) -> str:
    """Number lines exactly like `extract_context` so prompts match real scans."""
    return "\n".join(f"{i}: {line}" for i, line in enumerate(code.splitlines(), start=1))


def _to_finding(case: EvalCase) -> Finding:
    return Finding(
        fingerprint=f"sha256:eval-{case.case_id}",
        rule_id=case.rule_id,
        title=case.message[:80],
        severity=case.severity,
        language="python",
        location=Location(file=case.file, start_line=case.line, end_line=case.line),
        message=case.message,
        metadata=FindingMetadata(semgrep_version="eval", scanned_at="eval", repo_id="eval"),
        cwe=case.cwe,
    )


async def evaluate_cases(
    cases: list[EvalCase],
    client: LLMClient,
    *,
    budget: BudgetGuard,
    min_confidence: float = 0.6,
    lang: str = "en",
    jobs: int = 2,
) -> EvalReport:
    """Triage every case with `client` and score the final verdicts."""
    sem = asyncio.Semaphore(max(1, jobs))

    async def _one(case: EvalCase) -> tuple[CaseResult, int, float]:
        async with sem:
            outcome = await triage_finding(
                _to_finding(case),
                _numbered(case.code),
                client=client,
                budget=budget,
                min_confidence=min_confidence,
                lang=lang,
            )
        tv = outcome.verdict
        triaged = tv.status is TriageStatus.TRIAGED and tv.verdict is not None
        verdict = tv.verdict if triaged else None
        result = CaseResult(
            case=case,
            verdict=verdict,
            confidence=tv.confidence if triaged else None,
            passed=verdict is not None and verdict in case.accepted,
            rationale=tv.rationale,
        )
        return result, outcome.tokens_used, outcome.cost_usd

    outcomes = await asyncio.gather(*(_one(c) for c in cases))
    return EvalReport(
        model_id=client.model_id,
        results=tuple(r for r, _, _ in outcomes),
        tokens_used=sum(t for _, t, _ in outcomes),
        cost_usd=round(sum(c for _, _, c in outcomes), 6),
    )


def _fmt_score(score: tuple[int, int]) -> str:
    passed, total = score
    return f"{passed}/{total}"


def render_comparison_markdown(reports: list[EvalReport]) -> str:
    """Render a model-comparison summary plus a per-case verdict matrix."""
    lines = [
        "| Model | Doğru | Gerçek açıklar | Sömürülemeyenler | Doğrulanamadı | Token | Maliyet* |",
        "|---|---|---|---|---|---|---|",
    ]
    for rep in reports:
        lines.append(
            f"| `{rep.model_id}` | **{rep.passed}/{rep.total}** | "
            f"{_fmt_score(rep.true_positive_score)} | {_fmt_score(rep.non_exploitable_score)} | "
            f"{rep.unverified} | {rep.tokens_used} | ${rep.cost_usd:.4f} |"
        )
    lines.append("")
    lines.append("\\* Aegis'in muhafazakâr maliyet tahmini; gerçek fatura değildir.")
    if not reports:
        return "\n".join(lines) + "\n"

    lines.append("")
    header = "| Vaka | Beklenen | " + " | ".join(f"`{r.model_id}`" for r in reports) + " |"
    lines.append(header)
    lines.append("|---|---|" + "---|" * len(reports))
    for idx, case_result in enumerate(reports[0].results):
        case = case_result.case
        expected = "/".join(sorted(v.value for v in case.accepted))
        cells = []
        for rep in reports:
            res = rep.results[idx]
            if res.verdict is None:
                cells.append("❌ doğrulanamadı")
                continue
            mark = "✅" if res.passed else "❌"
            conf = f" {res.confidence:.2f}" if res.confidence is not None else ""
            cells.append(f"{mark} {res.verdict.value}{conf}")
        lines.append(f"| {case.case_id} | {expected} | " + " | ".join(cells) + " |")
    return "\n".join(lines) + "\n"
