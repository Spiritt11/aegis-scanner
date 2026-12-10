"""An unwritable state directory fails before any LLM spend; a lost cache entry only warns."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aegis.app import ScanRequest, TriageRequest, run_scan, run_triage
from aegis.config import AegisConfig, SecurityConfig, StoreConfig
from aegis.domain.enums import ReportFormat, TriageStatus, Verdict
from aegis.domain.errors import ConfigError
from aegis.enrich.llm import LLMResult
from aegis.persistence import AuditLog, DecisionStore
from aegis.reporting import render_report

pytestmark = pytest.mark.integration

_SAMPLE = Path("tests/fixtures/semgrep/sample_findings.json")


class _FakeSemgrep:
    def get_version(self) -> str:
        return "1.60.0"

    def scan(self, files: list[Path], **kwargs: object) -> dict[str, Any]:
        return json.loads(_SAMPLE.read_text(encoding="utf-8"))


class _CountingLLM:
    """Answers `uncertain` (accepted without evidence) and counts the requests."""

    model_id = "fake-gpt-4o-mini"

    def __init__(self) -> None:
        self.calls = 0

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 1500
    ) -> LLMResult:
        self.calls += 1
        reply = {
            "verdict": "uncertain",
            "confidence": 0.9,
            "severity_adjustment": "keep",
            "rationale": "Needs a human look.",
            "evidence": [],
        }
        return LLMResult(raw_text=json.dumps(reply), tokens_used=100, cost_usd=0.0001)


def _workspace(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "app").mkdir(parents=True)
    (root / "app" / "db.py").write_text("def q(user_id):\n    pass\n", encoding="utf-8")
    (root / "app" / "auth.py").write_text("def h(pw):\n    pass\n", encoding="utf-8")
    return root


def _config() -> AegisConfig:
    return AegisConfig(store=StoreConfig(enabled=False))


def _report_of(root: Path) -> tuple[Path, Any]:
    """A `--no-llm` JSON report of the workspace (what `aegis triage` is given)."""
    result = run_scan(
        _config(),
        ScanRequest(targets=["app"], workspace_root=root, no_llm=True),
        backend=_FakeSemgrep(),
    )
    path = root / "report.json"
    path.write_text(render_report(result, ReportFormat.JSON), encoding="utf-8")
    return path, result


def _unwritable_state_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`XDG_STATE_HOME` names a regular file, so nothing can be created below it (even as root)."""
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("", encoding="utf-8")
    monkeypatch.setenv("XDG_STATE_HOME", str(blocker))


def _scan(root: Path, llm: _CountingLLM, **kwargs: Any) -> Any:
    return run_scan(
        _config(),
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(),
        llm_client=llm,
        store=DecisionStore(root / "chroma", enabled=False),
        **kwargs,
    )


def _disk_full(self: AuditLog, record: object) -> Path:
    raise OSError(28, "No space left on device")


def test_scan_with_an_unwritable_state_dir_fails_before_any_llm_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _workspace(tmp_path)
    _unwritable_state_home(tmp_path, monkeypatch)
    llm = _CountingLLM()

    with pytest.raises(ConfigError) as excinfo:
        _scan(root, llm)

    assert excinfo.value.exit_code == 2
    assert "XDG_STATE_HOME" in excinfo.value.message
    assert llm.calls == 0  # nothing was spent


def test_triage_with_an_unwritable_state_dir_fails_before_any_llm_request(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _workspace(tmp_path)
    report_path, _ = _report_of(root)
    _unwritable_state_home(tmp_path, monkeypatch)
    llm = _CountingLLM()

    with pytest.raises(ConfigError, match="XDG_STATE_HOME"):
        run_triage(
            AegisConfig(
                store=StoreConfig(enabled=False), security=SecurityConfig(allow_network=True)
            ),
            TriageRequest(report_path=report_path, workspace_root=root),
            llm_client=llm,
            store=DecisionStore(root / "chroma", enabled=False),
        )

    assert llm.calls == 0


def test_analyst_decision_with_an_unwritable_state_dir_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _workspace(tmp_path)
    report_path, report = _report_of(root)
    _unwritable_state_home(tmp_path, monkeypatch)

    with pytest.raises(ConfigError, match="XDG_STATE_HOME"):
        run_triage(
            _config(),
            TriageRequest(
                report_path=report_path,
                workspace_root=root,
                fingerprint=report.findings[0].fingerprint,
                verdict=Verdict.FALSE_POSITIVE,
            ),
            store=DecisionStore(root / "chroma", enabled=False),
        )


def test_a_scan_with_nothing_to_triage_does_not_need_a_writable_state_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _workspace(tmp_path)
    _unwritable_state_home(tmp_path, monkeypatch)

    result = run_scan(
        _config(),
        ScanRequest(targets=["app"], workspace_root=root, no_llm=True),
        backend=_FakeSemgrep(),
    )

    assert result.findings  # `--no-llm` never touches the state directory


def test_a_failed_audit_write_warns_once_and_keeps_the_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _workspace(tmp_path)
    llm = _CountingLLM()
    monkeypatch.setattr(AuditLog, "append", _disk_full)

    result = _scan(root, llm, audit_log=AuditLog(root / "audit"))

    assert llm.calls == 2  # the run went on after the first lost entry
    assert all(f.triage.status is TriageStatus.TRIAGED for f in result.findings)
    lost = [w for w in result.warnings if "Audit kaydı yazılamadı" in w]
    assert len(lost) == 1  # one warning, not one per finding
    assert "No space left on device" in lost[0]


def test_triage_keeps_its_results_when_an_audit_write_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    root = _workspace(tmp_path)
    report_path, _ = _report_of(root)
    monkeypatch.setattr(AuditLog, "append", _disk_full)
    llm = _CountingLLM()

    result = run_triage(
        AegisConfig(store=StoreConfig(enabled=False), security=SecurityConfig(allow_network=True)),
        TriageRequest(report_path=report_path, workspace_root=root),
        llm_client=llm,
        store=DecisionStore(root / "chroma", enabled=False),
        audit_log=AuditLog(root / "audit"),
    )

    assert llm.calls == 2
    assert all(f.triage.status is TriageStatus.TRIAGED for f in result.findings)
    assert sum("Audit kaydı yazılamadı" in w for w in result.warnings) == 1
