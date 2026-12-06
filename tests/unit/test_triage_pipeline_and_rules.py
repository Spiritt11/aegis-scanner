"""Unit and integration tests for `run_triage`, `aegis triage`, and `aegis rules validate`."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aegis.app import ScanRequest, TriageRequest, run_scan, run_triage
from aegis.cli import app
from aegis.config import AegisConfig
from aegis.domain.enums import ReportFormat, TriageStatus, Verdict
from aegis.enrich.llm import LLMResult
from aegis.persistence import AuditLog, DecisionStore
from aegis.reporting import render_report

pytestmark = pytest.mark.unit
runner = CliRunner()


_FIXTURE_PATH = (
    Path(__file__).resolve().parents[1] / "fixtures" / "semgrep" / "sample_findings.json"
)


class _FakeSemgrep:
    def get_version(self) -> str:
        return "1.60.0"

    def scan(
        self,
        files: list[Path],
        *,
        rules_dir: Path | None = None,
        timeout_sec: int = 120,
        root: Path | None = None,
    ) -> dict[str, Any]:
        return json.loads(_FIXTURE_PATH.read_text(encoding="utf-8"))


def _cite_prompt_file(raw: str, user_prompt: str) -> str:
    """Make `source` evidence cite the file of the finding in the prompt (compliant fake LLM)."""
    match = re.search(r"^- file: (.+?):\d+-\d+$", user_prompt, re.MULTILINE)
    try:
        data = json.loads(raw)
    except ValueError:
        return raw
    if match and isinstance(data, dict):
        for item in data.get("evidence", []):
            if item.get("kind") == "source":
                item["file"] = match.group(1)
    return json.dumps(data)


class _FakeLLM:
    model_id = "fake-gpt-4o-mini"

    def __init__(self) -> None:
        self.prompts: list[str] = []

    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 1500,
    ) -> LLMResult:
        self.prompts.append(user)
        payload = json.dumps(
            {
                "verdict": "true_positive",
                "confidence": 0.88,
                "cwe": "CWE-89",
                "severity_adjustment": "keep",
                "rationale": "Confirmed via triage pipeline.",
                "evidence": [{"file": "app/db.py", "lines": "1", "kind": "source"}],
                "remediation": "Use parameterized query.",
            }
        )
        payload = _cite_prompt_file(payload, user)
        return LLMResult(raw_text=payload, tokens_used=100, cost_usd=0.0001)


def _write_initial_report(tmp_path: Path) -> Path:
    app_dir = tmp_path / "app"
    app_dir.mkdir(exist_ok=True)
    (app_dir / "db.py").write_text("x = 1\n", encoding="utf-8")
    (app_dir / "auth.py").write_text("y = 2\n", encoding="utf-8")
    res = run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=tmp_path, no_llm=True),
        backend=_FakeSemgrep(),
        scanned_at="2026-11-14T00:00:00Z",
    )
    report_path = tmp_path / "report.json"
    report_path.write_text(render_report(res, ReportFormat.JSON), encoding="utf-8")
    return report_path


def test_triage_manual_analyst_override(tmp_path: Path) -> None:
    report_path = _write_initial_report(tmp_path)
    raw = json.loads(report_path.read_text(encoding="utf-8"))
    target_fp = raw["findings"][0]["fingerprint"]

    audit = AuditLog(tmp_path / ".aegis" / "audit")
    store = DecisionStore(tmp_path / ".aegis" / "chroma", enabled=False)

    updated = run_triage(
        AegisConfig(),
        TriageRequest(
            report_path=report_path,
            workspace_root=tmp_path,
            fingerprint=target_fp,
            verdict=Verdict.FALSE_POSITIVE,
            rationale="Verified safe in middleware",
        ),
        store=store,
        audit_log=audit,
    )
    assert updated.findings[0].triage.status is TriageStatus.TRIAGED
    assert updated.findings[0].triage.verdict is Verdict.FALSE_POSITIVE
    assert updated.summary.by_verdict["false_positive"] == 1
    assert len(audit.iter_records()) == 1


def test_triage_llm_on_existing_report(tmp_path: Path) -> None:
    report_path = _write_initial_report(tmp_path)
    audit = AuditLog(tmp_path / ".aegis" / "audit")
    store = DecisionStore(tmp_path / ".aegis" / "chroma", enabled=False)

    updated = run_triage(
        AegisConfig(),
        TriageRequest(report_path=report_path, workspace_root=tmp_path),
        llm_client=_FakeLLM(),
        store=store,
        audit_log=audit,
    )
    assert updated.summary.by_verdict["true_positive"] == 2
    assert len(audit.iter_records()) == 2


def test_cli_triage_and_rules_validate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    report_path = _write_initial_report(tmp_path)
    raw = json.loads(report_path.read_text(encoding="utf-8"))
    target_fp = raw["findings"][0]["fingerprint"]

    res_triage = runner.invoke(
        app,
        [
            "triage",
            str(report_path),
            "--fingerprint",
            target_fp,
            "--verdict",
            "false_positive",
            "--rationale",
            "CLI override",
        ],
    )
    assert res_triage.exit_code == 0
    assert "Triyaj güncellendi" in res_triage.stdout

    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "valid.yml").write_text("rules:\n  - id: r1\n", encoding="utf-8")
    res_ok = runner.invoke(app, ["rules", "validate", "--rules", str(rules_dir)])
    assert res_ok.exit_code == 0
    assert "1 kural dosyası doğrulandı" in res_ok.stdout

    (rules_dir / "bad.yml").write_text("invalid: true\n", encoding="utf-8")
    res_bad = runner.invoke(app, ["rules", "validate", "--rules", str(rules_dir)])
    assert res_bad.exit_code == 2

    (rules_dir / "bad.yml").unlink()
    from aegis.domain.errors import ScannerError

    monkeypatch.setattr(
        "aegis.detection.semgrep.SemgrepRunner.validate_rules",
        lambda self, rd: (_ for _ in ()).throw(ScannerError("invalid semgrep rule")),
    )
    res_strict = runner.invoke(app, ["rules", "validate", "--rules", str(rules_dir), "--strict"])
    assert res_strict.exit_code == 3
    assert "invalid semgrep rule" in res_strict.stderr


def test_extract_project_runtime_info_and_prompt_inclusion(tmp_path: Path) -> None:
    from aegis.domain.enums import Severity
    from aegis.domain.models import Finding, FindingMetadata, Location
    from aegis.enrich import build_triage_prompts, extract_project_runtime_info

    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nrequires-python = ">=3.10"\n',
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        '{"name": "demo", "engines": {"node": ">=18"}}',
        encoding="utf-8",
    )

    info = extract_project_runtime_info(tmp_path)
    assert "requires-python=>=3.10" in info
    assert "node=>=18" in info

    finding = Finding(
        fingerprint="sha256:rt",
        rule_id="python.lang.compatibility.python37.python37-compatibility-importlib2",
        title="importlib2",
        severity=Severity.HIGH,
        language="python",
        location=Location(file="app.py", start_line=1, end_line=1),
        message="requires Python 3.7",
        metadata=FindingMetadata(
            semgrep_version="1.60.0", scanned_at="2026-11-14T00:00:00Z", repo_id="r1"
        ),
    )
    sys_prompt, user_prompt = build_triage_prompts(
        finding, "1: from importlib import resources", runtime_info=info
    )
    assert "compatibility warning" in sys_prompt
    assert "project_runtime: requires-python=>=3.10" in user_prompt


def test_triage_uses_configured_language_for_prompt_and_version(tmp_path: Path) -> None:
    from aegis.config import TriageConfig
    from aegis.enrich import triage_prompt_version

    report_path = _write_initial_report(tmp_path)
    audit = AuditLog(tmp_path / ".aegis" / "audit")
    store = DecisionStore(tmp_path / ".aegis" / "chroma", enabled=False)
    llm = _FakeLLM()
    cfg = AegisConfig(triage=TriageConfig(lang="tr"))
    run_triage(
        cfg,
        TriageRequest(report_path=report_path, workspace_root=tmp_path),
        llm_client=llm,
        store=store,
        audit_log=audit,
    )
    assert llm.prompts and all("Turkish" in p for p in llm.prompts)
    versions = {r["prompt_version"] for r in audit.iter_records()}
    assert versions == {triage_prompt_version("tr")}


def test_triage_command_skips_informational_findings(tmp_path: Path) -> None:
    report_path = _write_initial_report(tmp_path)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    data["findings"][0]["severity"] = "info"
    report_path.write_text(json.dumps(data), encoding="utf-8")
    llm = _FakeLLM()

    updated = run_triage(
        AegisConfig(),
        TriageRequest(report_path=report_path, workspace_root=tmp_path),
        llm_client=llm,
        store=DecisionStore(tmp_path / ".aegis" / "chroma", enabled=False),
        audit_log=AuditLog(tmp_path / ".aegis" / "audit"),
    )
    assert len(llm.prompts) == 1
    assert updated.findings[0].triage.status is TriageStatus.SKIPPED


def test_triage_with_only_informational_findings_needs_no_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Qodo PR #6: `aegis triage` checked the network and built a client before filtering, so an
    # info-only report failed instead of being written back unchanged.
    def _fail(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("LLM client must not be built")

    monkeypatch.setattr("aegis.app.triage_pipeline.build_llm_client", _fail)
    report_path = _write_initial_report(tmp_path)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    for finding in data["findings"]:
        finding["severity"] = "info"
    report_path.write_text(json.dumps(data), encoding="utf-8")

    updated = run_triage(  # default config: allow_network=false
        AegisConfig(),
        TriageRequest(report_path=report_path, workspace_root=tmp_path),
        store=DecisionStore(tmp_path / ".aegis" / "chroma", enabled=False),
        audit_log=AuditLog(tmp_path / ".aegis" / "audit"),
    )
    assert all(f.triage.status is TriageStatus.SKIPPED for f in updated.findings)


def test_triage_with_pending_findings_still_requires_network(tmp_path: Path) -> None:
    from aegis.domain.errors import ConfigError

    report_path = _write_initial_report(tmp_path)
    with pytest.raises(ConfigError, match="allow_network"):
        run_triage(
            AegisConfig(),  # allow_network=false, no client injected
            TriageRequest(report_path=report_path, workspace_root=tmp_path),
            store=DecisionStore(tmp_path / ".aegis" / "chroma", enabled=False),
            audit_log=AuditLog(tmp_path / ".aegis" / "audit"),
        )


def test_triage_client_setup_failure_is_a_config_error(tmp_path: Path) -> None:
    from aegis.config import SecurityConfig, TriageConfig
    from aegis.domain.errors import ConfigError

    report_path = _write_initial_report(tmp_path)
    cfg = AegisConfig(
        triage=TriageConfig(provider="anthropic"),
        security=SecurityConfig(allow_network=True),  # network on, but no API key
    )
    with pytest.raises(ConfigError, match="AEGIS_LLM_API_KEY") as excinfo:
        run_triage(
            cfg,
            TriageRequest(report_path=report_path, workspace_root=tmp_path),
            store=DecisionStore(tmp_path / ".aegis" / "chroma", enabled=False),
            audit_log=AuditLog(tmp_path / ".aegis" / "audit"),
        )
    assert excinfo.value.exit_code == 2


def test_cli_triage_without_api_key_exits_nonzero_and_keeps_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `EnrichmentError.exit_code` is 0 ("non-fatal" for scan): `aegis triage` used to print the
    # error and still exit 0, so CI counted a triage that never ran as success.
    monkeypatch.chdir(tmp_path)
    report_path = _write_initial_report(tmp_path)
    before = report_path.read_text(encoding="utf-8")
    monkeypatch.setenv("AEGIS_ALLOW_NETWORK", "true")
    monkeypatch.setenv("AEGIS_LLM_PROVIDER", "anthropic")
    monkeypatch.delenv("AEGIS_LLM_API_KEY", raising=False)
    monkeypatch.delenv("AEGIS_LLM_BASE_URL", raising=False)
    monkeypatch.setattr("aegis.config._global_dotenv_path", lambda: tmp_path / "no-global.env")

    res = runner.invoke(app, ["triage", str(report_path)])

    assert res.exit_code == 2
    assert "AEGIS_LLM_API_KEY" in res.stderr
    assert "Triyaj güncellendi" not in res.stdout
    assert report_path.read_text(encoding="utf-8") == before


def test_exposure_survives_the_json_report_round_trip(tmp_path: Path) -> None:
    import dataclasses

    from aegis.app.triage_pipeline import _load_scan_result

    report_path = _write_initial_report(tmp_path)
    loaded = _load_scan_result(report_path)
    loaded.findings[0] = dataclasses.replace(loaded.findings[0], exposure="flagged-line")
    report_path.write_text(render_report(loaded, ReportFormat.JSON), encoding="utf-8")
    again = _load_scan_result(report_path)
    assert [f.exposure for f in again.findings] == ["flagged-line", None]


@pytest.mark.parametrize("value", ["FLAGGED-LINE", True, "flagged-line ", 1, "MISSING"])
def test_report_loader_accepts_only_the_exact_exposure_value(tmp_path: Path, value: Any) -> None:
    from aegis.app.triage_pipeline import _load_scan_result

    report_path = _write_initial_report(tmp_path)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    for finding in data["findings"]:
        if value == "MISSING":
            finding.pop("exposure", None)  # report written before the field existed
        else:
            finding["exposure"] = value
    report_path.write_text(json.dumps(data), encoding="utf-8")
    assert all(f.exposure is None for f in _load_scan_result(report_path).findings)
