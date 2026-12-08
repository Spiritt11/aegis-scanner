"""Unit tests for Markdown FP sections, AuditLog pruning, and env config overrides."""

from __future__ import annotations

from datetime import date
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
from aegis.persistence.audit import AuditLog
from aegis.reporting import render_report

pytestmark = pytest.mark.unit


def test_markdown_false_positives_and_warnings() -> None:
    meta = FindingMetadata(
        semgrep_version="1.60.0", scanned_at="2026-11-14T00:00:00Z", repo_id="r1"
    )
    fp_finding = Finding(
        fingerprint="sha256:fp",
        rule_id="py.fp",
        title="False positive",
        severity=Severity.LOW,
        language="python",
        location=Location(file="app/util.py", start_line=5, end_line=5),
        message="msg",
        metadata=meta,
        triage=TriageVerdict(
            status=TriageStatus.TRIAGED,
            verdict=Verdict.FALSE_POSITIVE,
            confidence=0.95,
            rationale="Sanitized upstream",
            remediation="None needed",
        ),
    )
    result = ScanResult(
        run=RunMetadata(
            started_at="2026-11-14T00:00:00Z",
            duration_ms=5,
            target=".",
            mode=ScanMode.ONLINE,
            semgrep_version="1.60.0",
            budget=BudgetSummary(),
        ),
        summary=ScanSummary(
            total=1,
            by_severity={"critical": 0, "high": 0, "medium": 0, "low": 1},
            by_verdict={
                "true_positive": 0,
                "false_positive": 1,
                "uncertain": 0,
                "skipped": 0,
                "unverified": 0,
            },
        ),
        findings=[fp_finding],
        warnings=["app/big.py: atlandı"],
    )

    md_compact = render_report(result, ReportFormat.MD, include_false_positives=False)
    assert "Öncelikli bulgu bulunamadı." in md_compact
    assert "Yanlış Pozitif Olarak İşaretlenenler (1)" in md_compact
    assert "app/big.py: atlandı" in md_compact

    md_full = render_report(result, ReportFormat.MD, include_false_positives=True)
    assert "Önerilen düzeltme" in md_full


def test_audit_log_prune(tmp_path: Path) -> None:
    audit_dir = tmp_path / "audit"
    audit_dir.mkdir()
    (audit_dir / "2026-01-01.jsonl").write_text('{"a": 1}\n', encoding="utf-8")
    (audit_dir / "2026-11-14.jsonl").write_text('{"b": 2}\n', encoding="utf-8")
    (audit_dir / "notes.jsonl").write_text("ignore\n", encoding="utf-8")

    log = AuditLog(audit_dir)
    removed = log.prune(date(2026, 6, 1))
    assert removed == 1
    assert not (audit_dir / "2026-01-01.jsonl").exists()
    assert (audit_dir / "2026-11-14.jsonl").exists()


def test_config_env_overrides(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AEGIS_LLM_PROVIDER", "ollama")
    monkeypatch.setenv("AEGIS_LLM_MODEL", "llama3.1")
    monkeypatch.setenv("AEGIS_ALLOW_NETWORK", "true")
    monkeypatch.setenv("AEGIS_LLM_API_KEY", "sk-env-only")

    cfg = load_config()
    assert cfg.triage.provider == "ollama"
    assert cfg.triage.model == "llama3.1"
    assert cfg.security.allow_network is True
    assert cfg.llm_api_key == "sk-env-only"

    monkeypatch.setenv("AEGIS_ALLOW_NETWORK", "maybe")
    with pytest.raises(ConfigError, match="boolean"):
        load_config()


def test_audit_cache_ignores_other_prompt_versions_and_older_confirmations(
    tmp_path: Path,
) -> None:
    from aegis.persistence.audit import AuditLog, AuditRecord

    audit = AuditLog(tmp_path / "audit")

    def _rec(fp: str, verdict: str, version: str, *, schema_ok: bool = True) -> AuditRecord:
        return AuditRecord(
            ts="t",
            event="triage",
            fingerprint=fp,
            rule_id="r",
            verdict=verdict,
            confidence=0.9,
            model_id="m",
            prompt_hash="h",
            tokens=1,
            cost_usd=0.0,
            evidence=[],
            schema_ok=schema_ok,
            prompt_version=version,
        )

    audit.append(_rec("fp-legacy", "true_positive", ""))  # pre-versioning record
    audit.append(_rec("fp-old", "true_positive", "v1"))  # older prompt
    audit.append(_rec("fp-flip", "true_positive", "v2"))
    audit.append(_rec("fp-flip", "uncertain", "v2"))  # newer --no-cache rerun
    audit.append(_rec("fp-keep", "false_positive", "v2"))
    audit.append(_rec("fp-keep", "true_positive", "v2", schema_ok=False))  # failed call
    audit.append(_rec("fp-ok", "true_positive", "v2"))

    cached = audit.latest_verified_by_fingerprint(model_id="m", prompt_version="v2")
    assert set(cached) == {"fp-keep", "fp-ok"}
    assert cached["fp-keep"]["verdict"] == "false_positive"
    # Without a version filter, legacy behaviour (latest schema-valid record) applies.
    unfiltered = audit.latest_verified_by_fingerprint(model_id="m")
    assert "fp-legacy" in unfiltered and "fp-flip" not in unfiltered


def test_markdown_summary_counts_info_findings() -> None:
    meta = FindingMetadata(semgrep_version="1", scanned_at="t", repo_id="r")
    info = Finding(
        fingerprint="sha256:info",
        rule_id="python.lang.compatibility.python36.python36-compatibility-Popen1",
        title="compat",
        severity=Severity.INFO,
        language="python",
        location=Location(file="app.py", start_line=3, end_line=3),
        message="msg",
        metadata=meta,
    )
    result = ScanResult(
        run=RunMetadata(
            started_at="t", duration_ms=1, target=".", mode=ScanMode.NO_LLM, semgrep_version="1"
        ),
        summary=ScanSummary(
            total=1, by_severity={"critical": 0, "high": 0, "medium": 0, "low": 0}, by_verdict={}
        ),
        findings=[info],
    )
    md = render_report(result, ReportFormat.MD)
    assert "| Medium / Low / Info | 0 / 0 / 1 |" in md


def test_markdown_lists_informational_findings_outside_the_priority_table() -> None:
    meta = FindingMetadata(semgrep_version="1", scanned_at="t", repo_id="r")

    def _f(fp: str, rule: str, sev: Severity, line: int) -> Finding:
        return Finding(
            fingerprint=fp,
            rule_id=rule,
            title=rule,
            severity=sev,
            language="python",
            location=Location(file="app.py", start_line=line, end_line=line),
            message="msg",
            metadata=meta,
        )

    result = ScanResult(
        run=RunMetadata(
            started_at="t", duration_ms=1, target=".", mode=ScanMode.NO_LLM, semgrep_version="1"
        ),
        summary=ScanSummary(
            total=2, by_severity={"critical": 0, "high": 1, "medium": 0, "low": 0}, by_verdict={}
        ),
        findings=[
            _f("sha256:a", "py.compat", Severity.INFO, 1),
            _f("sha256:b", "py.sqli", Severity.HIGH, 2),
        ],
    )
    md = render_report(result, ReportFormat.MD)
    priority = md.split("## Öncelikli Bulgular", 1)[1].split("<details>", 1)[0]
    assert "py.sqli" in priority
    assert "py.compat" not in priority
    assert "<summary>Bilgilendirme (1)</summary>" in md
    assert "`py.compat` @ `app.py:1`" in md


def test_audit_iter_records_skips_corrupt_and_too_deeply_nested_lines(tmp_path: Path) -> None:
    # `json.loads` raises RecursionError (not JSONDecodeError) for a line nested too deeply.
    audit_dir = tmp_path / "audit"
    audit_dir.mkdir()
    lines = ['{"fingerprint": "fp-1"}', "[" * 100_000, "not json", '{"fingerprint": "fp-2"}']
    (audit_dir / "2026-12-01.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")

    records = AuditLog(audit_dir).iter_records()

    assert [r["fingerprint"] for r in records] == ["fp-1", "fp-2"]


_VALID_CACHED = {"verdict": "true_positive", "confidence": 0.9, "model_id": "m"}


@pytest.mark.parametrize(
    "override",
    [
        {"verdict": None},
        {"verdict": "maybe"},
        {"confidence": "high"},
        {"confidence": True},
        {"confidence": float("nan")},
        {"confidence": float("inf")},
        {"confidence": -0.1},
        {"confidence": 1.5},
        {"confidence": 10**400},
        {"severity_adjustment": "bogus"},
        {"evidence": 5},
    ],
)
def test_verdict_from_cache_rejects_invalid_records_with_value_error(
    override: dict[str, object],
) -> None:
    from aegis.app.scan_pipeline import _verdict_from_cache

    with pytest.raises(ValueError):
        _verdict_from_cache({**_VALID_CACHED, **override})


@pytest.mark.parametrize("confidence", [None, 0, 0.0, 0.5, 1, 1.0])
def test_verdict_from_cache_accepts_confidence_within_unit_interval(
    confidence: float | None,
) -> None:
    from aegis.app.scan_pipeline import _verdict_from_cache

    verdict = _verdict_from_cache({**_VALID_CACHED, "confidence": confidence})

    assert verdict.verdict is Verdict.TRUE_POSITIVE
    assert verdict.confidence == confidence


def test_utc_now_iso_is_a_utc_timestamp_with_z_suffix() -> None:
    from datetime import datetime

    from aegis.persistence.audit import DEFAULT_AUDIT_DIR, utc_now_iso

    stamp = utc_now_iso()

    assert stamp.endswith("Z") and "+" not in stamp
    offset = datetime.fromisoformat(stamp).utcoffset()
    assert offset is not None and offset.total_seconds() == 0
    assert AuditLog().audit_dir == DEFAULT_AUDIT_DIR == Path(".aegis/audit")
