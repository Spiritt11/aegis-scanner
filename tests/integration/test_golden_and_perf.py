"""Integration tests for optional CrewAI wrapper and large-batch performance."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any

import pytest

from aegis.detection.normalize import normalize_semgrep_results
from aegis.domain.enums import ReportFormat, ScanMode
from aegis.domain.errors import EnrichmentError
from aegis.domain.models import BudgetSummary, RunMetadata, ScanResult, ScanSummary
from aegis.enrich.budget import BudgetGuard
from aegis.enrich.crew import TriageCrew
from aegis.enrich.llm import LLMResult
from aegis.reporting import render_report

pytestmark = pytest.mark.integration


class _DummyLLM:
    model_id = "dummy"

    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 1500,
    ) -> LLMResult:
        return LLMResult(raw_text="{}", tokens_used=1, cost_usd=0.0)


def test_triage_crew_raises_when_crewai_not_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(TriageCrew, "is_available", staticmethod(lambda: False))
    crew = TriageCrew(client=_DummyLLM(), budget=BudgetGuard())
    with pytest.raises(EnrichmentError, match="CrewAI kurulu değil"):
        asyncio.run(crew.triage_batch([]))


def test_large_batch_normalization_and_reporting_performance(tmp_path: Path) -> None:
    raw = {
        "results": [
            {
                "check_id": f"py.rule.{i % 10}",
                "path": f"src/mod_{i % 25}.py",
                "start": {"line": i + 1, "col": 1},
                "end": {"line": i + 1, "col": 20},
                "extra": {
                    "severity": "ERROR" if i % 3 == 0 else "WARNING",
                    "message": f"Finding {i}",
                    "lines": f"x_{i} = eval(user_input)",
                },
            }
            for i in range(1000)
        ],
        "errors": [],
    }
    t0 = time.monotonic()
    findings = normalize_semgrep_results(
        raw,
        semgrep_version="1.60.0",
        scanned_at="2026-11-14T00:00:00Z",
        repo_id="sha256:perf",
        root=tmp_path,
    )
    result = ScanResult(
        run=RunMetadata(
            started_at="2026-11-14T00:00:00Z",
            duration_ms=10,
            target="src",
            mode=ScanMode.NO_LLM,
            semgrep_version="1.60.0",
            budget=BudgetSummary(),
        ),
        summary=ScanSummary(
            total=len(findings),
            by_severity={"critical": 0, "high": 334, "medium": 666, "low": 0},
            by_verdict={
                "true_positive": 0,
                "false_positive": 0,
                "uncertain": 0,
                "skipped": 1000,
                "unverified": 0,
            },
        ),
        findings=findings,
    )
    for fmt in (ReportFormat.JSON, ReportFormat.SARIF, ReportFormat.MD):
        rendered = render_report(result, fmt)
        assert len(rendered) > 100
    elapsed = time.monotonic() - t0
    assert len(findings) == 1000
    assert elapsed < 5.0
