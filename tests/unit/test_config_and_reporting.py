"""Unit tests for config validation, budget guard, and report renderers."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from aegis.config import load_config
from aegis.domain.enums import ReportFormat, ScanMode, Severity, TriageStatus, Verdict
from aegis.domain.errors import ConfigError
from aegis.domain.models import (
    BudgetSummary,
    Finding,
    FindingMetadata,
    Location,
    RunMetadata,
    ScanResult,
    ScanSummary,
    TriageVerdict,
)
from aegis.enrich.budget import BudgetGuard
from aegis.reporting import render_report

pytestmark = pytest.mark.unit


def test_config_rejects_secrets_in_toml(tmp_path: Path) -> None:
    cfg_file = tmp_path / "aegis.toml"
    cfg_file.write_text('[triage]\napi_key = "sk-1234567890"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="secret"):
        load_config(cfg_file)


def test_config_rejects_unknown_keys(tmp_path: Path) -> None:
    cfg_file = tmp_path / "aegis.toml"
    cfg_file.write_text("[scan]\nunknown_option = true\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(cfg_file)


def test_budget_guard_stops_when_exceeded() -> None:
    async def _run() -> None:
        guard = BudgetGuard(max_usd=0.01, max_tokens=1000)
        assert await guard.can_spend(500) is True
        await guard.record(600, 0.005)
        assert await guard.can_spend(500) is False
        assert guard.summary().exceeded is True

    asyncio.run(_run())


def test_reservation_conflict_refuses_only_that_call_and_does_not_latch() -> None:
    # `exceeded` is permanent. A refusal caused only by another call's in-flight reservation used
    # to set it, so every later call was refused although the reservation was long released.
    async def _run() -> None:
        guard = BudgetGuard(max_usd=0, max_tokens=3000)
        assert await guard.try_reserve(2000) is True
        assert await guard.try_reserve(2000) is False  # 2000 reserved + 2000 asked > 3000
        assert guard.exceeded is False
        await guard.record(1200, 0.0, reserved=2000)
        assert await guard.try_reserve(500) is True  # 1200 spent + 500 fits
        assert guard.summary().exceeded is False

    asyncio.run(_run())


def test_released_reservation_reopens_the_budget() -> None:
    async def _run() -> None:
        guard = BudgetGuard(max_usd=0, max_tokens=3000)
        assert await guard.try_reserve(2000) is True
        assert await guard.can_spend(2000) is False
        await guard.release_reservation(2000)  # the call failed: nothing was spent
        assert await guard.can_spend(2000) is True
        assert await guard.try_reserve(2000) is True
        assert guard.exceeded is False

    asyncio.run(_run())


@pytest.mark.parametrize(
    ("max_usd", "max_tokens", "tokens", "cost"),
    [(0.0, 1000, 1000, 0.0), (0.01, 0, 10, 0.01), (0.01, 100_000, 10, 0.02)],
)
def test_realized_spend_at_a_limit_stays_exceeded(
    max_usd: float, max_tokens: int, tokens: int, cost: float
) -> None:
    async def _run() -> None:
        guard = BudgetGuard(max_usd=max_usd, max_tokens=max_tokens)
        assert await guard.try_reserve(5) is True
        await guard.record(tokens, cost, reserved=5)
        assert guard.exceeded is True
        assert await guard.try_reserve(1) is False
        assert await guard.can_spend(0) is False

    asyncio.run(_run())


def test_sarif_and_markdown_rendering() -> None:
    meta = FindingMetadata(
        semgrep_version="1.60.0", scanned_at="2026-11-14T00:00:00Z", repo_id="r1"
    )
    f = Finding(
        fingerprint="sha256:abc",
        rule_id="py.sqli",
        title="SQLi <script>alert(1)</script>",
        severity=Severity.HIGH,
        language="python",
        location=Location(file="app/db.py", start_line=10, end_line=10),
        message="Bad `query` | pipe",
        metadata=meta,
        cwe="CWE-89",
        triage=TriageVerdict(
            status=TriageStatus.TRIAGED,
            verdict=Verdict.TRUE_POSITIVE,
            confidence=0.9,
            rationale="Unsanitized input",
        ),
    )
    result = ScanResult(
        run=RunMetadata(
            started_at="2026-11-14T00:00:00Z",
            duration_ms=10,
            target=".",
            mode=ScanMode.ONLINE,
            semgrep_version="1.60.0",
            llm_model="gpt-4o-mini",
            budget=BudgetSummary(tokens_used=100, cost_usd=0.0001, exceeded=False),
        ),
        summary=ScanSummary(
            total=1,
            by_severity={"critical": 0, "high": 1, "medium": 0, "low": 0},
            by_verdict={
                "true_positive": 1,
                "false_positive": 0,
                "uncertain": 0,
                "skipped": 0,
                "unverified": 0,
            },
        ),
        findings=[f],
    )

    sarif_data = json.loads(render_report(result, ReportFormat.SARIF))
    assert sarif_data["version"] == "2.1.0"
    assert sarif_data["runs"][0]["results"][0]["level"] == "error"

    md = render_report(result, ReportFormat.MD)
    assert "&lt;script&gt;" in md
    assert "\\| pipe" in md
