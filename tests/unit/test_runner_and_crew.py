"""Unit tests for git-diff target resolution and the optional CrewAI wrapper."""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

import pytest

from aegis.detection.runner import _git_changed_files
from aegis.domain.enums import Severity, Verdict
from aegis.domain.errors import EnrichmentError, TargetError
from aegis.domain.models import Finding, FindingMetadata, Location
from aegis.enrich.budget import BudgetGuard
from aegis.enrich.crew import TriageCrew
from aegis.enrich.llm import LLMResult

pytestmark = pytest.mark.unit


def _fake_git(
    monkeypatch: pytest.MonkeyPatch, *, returncode: int = 0, stdout: str = "", stderr: str = ""
) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/git")

    def _run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append({"args": args, "shell": kwargs.get("shell")})
        # Real git output is bytes (paths need not be valid UTF-8); `-z` separates names by NUL.
        return subprocess.CompletedProcess(
            args, returncode, stdout=stdout.encode(), stderr=stderr.encode()
        )

    monkeypatch.setattr("subprocess.run", _run)
    return calls


def test_git_changed_files_against_head(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    calls = _fake_git(monkeypatch, stdout="app/a.py\0\0app/b.py\0")
    changed = _git_changed_files(tmp_path, None)
    assert changed == {(tmp_path / "app/a.py").resolve(), (tmp_path / "app/b.py").resolve()}
    assert calls[0]["shell"] is False
    assert calls[0]["args"][-1] == "HEAD"


def test_git_changed_files_against_baseline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _fake_git(monkeypatch, stdout="")
    assert _git_changed_files(tmp_path, "origin/main") == set()
    assert calls[0]["args"][-1] == "origin/main...HEAD"


def test_git_changed_files_reports_git_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_git(monkeypatch, returncode=128, stderr="unknown revision")
    with pytest.raises(TargetError, match="unknown revision"):
        _git_changed_files(tmp_path, "nope")


def test_git_changed_files_handles_missing_git_and_os_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda _: None)
    with pytest.raises(TargetError, match="git komutu bulunamadı"):
        _git_changed_files(tmp_path, None)

    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/git")

    def _boom(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="git", timeout=10)

    monkeypatch.setattr("subprocess.run", _boom)
    with pytest.raises(TargetError, match="Git diff çalıştırılamadı"):
        _git_changed_files(tmp_path, None)


class _TPClient:
    model_id = "fake"

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 4096
    ) -> LLMResult:
        raw = json.dumps(
            {
                "verdict": "true_positive",
                "confidence": 0.9,
                "cwe": "CWE-89",
                "severity_adjustment": "keep",
                "rationale": "SQL interpolation",
                "evidence": [
                    {"file": "app/db.py", "lines": "1", "kind": "source"},
                    {"file": "app/db.py", "lines": "1", "kind": "sink"},
                ],
                "remediation": "Use parameters.",
            }
        )
        return LLMResult(raw_text=raw, tokens_used=10, cost_usd=0.0)


def _finding() -> Finding:
    return Finding(
        fingerprint="sha256:c",
        rule_id="py.sqli",
        title="SQLi",
        severity=Severity.MEDIUM,
        language="python",
        location=Location(file="app/db.py", start_line=1, end_line=1),
        message="msg",
        metadata=FindingMetadata(semgrep_version="1.60.0", scanned_at="t", repo_id="r"),
    )


def test_crew_requires_crewai(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(TriageCrew, "is_available", staticmethod(lambda: False))
    crew = TriageCrew(client=_TPClient(), budget=BudgetGuard())
    with pytest.raises(EnrichmentError, match="CrewAI kurulu değil"):
        asyncio.run(crew.triage_batch([(_finding(), "", None)]))


def test_crew_delegates_to_triage_finding(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setitem(sys.modules, "crewai", types.ModuleType("crewai"))
    assert TriageCrew.is_available() is True
    crew = TriageCrew(client=_TPClient(), budget=BudgetGuard(max_usd=0, max_tokens=0))
    outcomes = asyncio.run(crew.triage_batch([(_finding(), "1: q = f'{x}'", None)]))
    assert len(outcomes) == 1
    assert outcomes[0].verdict.verdict is Verdict.TRUE_POSITIVE
