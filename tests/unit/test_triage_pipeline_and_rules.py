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


def test_cli_triage_override_is_recorded_in_the_user_state_dir_not_in_the_repo(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis.app.state import audit_dir_for

    report_path = _write_initial_report(tmp_path)
    (tmp_path / "aegis.toml").write_text("[store]\nenabled = false\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    fingerprint = json.loads(report_path.read_text(encoding="utf-8"))["findings"][0]["fingerprint"]

    res = runner.invoke(
        app,
        ["triage", str(report_path), "--fingerprint", fingerprint, "--verdict", "false_positive"],
    )

    assert res.exit_code == 0
    records = AuditLog(audit_dir_for(tmp_path.resolve())).iter_records()
    assert [r["event"] for r in records] == ["analyst_override"]
    assert not (tmp_path / ".aegis").exists()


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


# --- One audit record for scan, triage and analyst overrides -----------------------------------
class _ScriptedLLM:
    """Compliant fake LLM that always answers `true_positive` with the given extra fields."""

    model_id = "fake-gpt-4o-mini"

    def __init__(self) -> None:
        self.prompts: list[str] = []

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 1500
    ) -> LLMResult:
        self.prompts.append(user)
        payload = json.dumps(
            {
                "verdict": "true_positive",
                "confidence": 0.88,
                "severity_adjustment": "raise",
                "rationale": "Confirmed via triage pipeline.",
                "evidence": [{"file": "app/db.py", "lines": "1", "kind": "source"}],
                "remediation": "Use ast.literal_eval",
            }
        )
        return LLMResult(raw_text=_cite_prompt_file(payload, user), tokens_used=100, cost_usd=0.0)


class _StubStore(DecisionStore):
    """Disabled-store stand-in whose similarity lookup is scripted."""

    def __init__(self, similar: list[str] | None = None, error: Exception | None = None) -> None:
        super().__init__(Path("unused"), enabled=False)
        self.queries: list[tuple[str, str | None]] = []
        self._similar = similar or []
        self._error = error

    def query_similar(
        self,
        summary_text: str,
        *,
        repo_id: str,
        n_results: int = 5,
        prompt_version: str | None = None,
    ) -> list[str]:
        self.queries.append((repo_id, prompt_version))
        if self._error is not None:
            raise self._error
        return list(self._similar)


def _triage_whole_report(
    tmp_path: Path, llm: _ScriptedLLM, store: DecisionStore | None = None
) -> Any:
    return run_triage(
        AegisConfig(),
        TriageRequest(report_path=_write_initial_report(tmp_path), workspace_root=tmp_path),
        llm_client=llm,
        store=store or DecisionStore(tmp_path / ".aegis" / "chroma", enabled=False),
        audit_log=AuditLog(tmp_path / ".aegis" / "audit"),
    )


def test_triage_writes_remediation_and_severity_adjustment_to_the_audit_log(
    tmp_path: Path,
) -> None:
    _triage_whole_report(tmp_path, _ScriptedLLM())

    records = AuditLog(tmp_path / ".aegis" / "audit").iter_records()

    assert len(records) == 2
    assert {r["remediation"] for r in records} == {"Use ast.literal_eval"}
    assert {r["severity_adjustment"] for r in records} == {"raise"}


def test_scan_reuses_a_verdict_written_by_triage_with_remediation_and_adjustment(
    tmp_path: Path,
) -> None:
    # `aegis triage` used to write a thinner audit record than `aegis scan`; the next scan then
    # served the verdict from the cache without its advice and severity adjustment.
    from aegis.domain.enums import SeverityAdjustment

    _triage_whole_report(tmp_path, _ScriptedLLM())

    rescan = run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=tmp_path),
        backend=_FakeSemgrep(),
        llm_client=_ScriptedLLM(),
        store=DecisionStore(tmp_path / ".aegis" / "chroma", enabled=False),
        audit_log=AuditLog(tmp_path / ".aegis" / "audit"),
        scanned_at="2026-11-14T00:00:00Z",
    )

    assert rescan.run.budget.tokens_used == 0  # both findings came from the cache
    for finding in rescan.findings:
        assert finding.triage.remediation == "Use ast.literal_eval"
        assert finding.triage.severity_adjustment is SeverityAdjustment.RAISE


def test_analyst_override_audit_record_is_complete(tmp_path: Path) -> None:
    report_path = _write_initial_report(tmp_path)
    target = json.loads(report_path.read_text(encoding="utf-8"))["findings"][0]
    audit = AuditLog(tmp_path / ".aegis" / "audit")

    run_triage(
        AegisConfig(),
        TriageRequest(
            report_path=report_path,
            workspace_root=tmp_path,
            fingerprint=target["fingerprint"],
            verdict=Verdict.FALSE_POSITIVE,
            rationale="Verified safe in middleware",
        ),
        store=DecisionStore(tmp_path / ".aegis" / "chroma", enabled=False),
        audit_log=audit,
    )

    (record,) = audit.iter_records()
    assert record["event"] == "analyst_override"
    assert record["model_id"] == "analyst"
    assert record["verdict"] == "false_positive"
    assert record["confidence"] == 1.0
    assert record["rationale"] == "Verified safe in middleware"
    assert record["severity_adjustment"] == "keep"
    assert record["prompt_hash"] == "manual"
    assert record["repo_id"] == target["metadata"]["repo_id"]
    assert record["file_path"] == target["location"]["file"]
    assert record["ts"].endswith("Z")


def test_triage_prompt_includes_runtime_info_and_similar_decisions(tmp_path: Path) -> None:
    # `aegis scan` gave the LLM the project runtime and past decisions; `aegis triage` did not.
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nrequires-python = ">=3.10"\n', encoding="utf-8"
    )
    store = _StubStore(similar=["[py.sqli] app/db.py -> false_positive: sanitized upstream"])
    llm = _ScriptedLLM()

    _triage_whole_report(tmp_path, llm, store)

    assert len(llm.prompts) == 2
    for prompt in llm.prompts:
        assert "project_runtime: requires-python=>=3.10" in prompt
        assert "sanitized upstream" in prompt
    assert {repo_id for repo_id, _ in store.queries} == {
        json.loads((tmp_path / "report.json").read_text(encoding="utf-8"))["findings"][0][
            "metadata"
        ]["repo_id"]
    }


def test_triage_similarity_lookup_failure_warns_once_and_still_triages(tmp_path: Path) -> None:
    from aegis.domain.errors import EnrichmentError

    store = _StubStore(error=EnrichmentError("ChromaDB kurulu değil"))

    result = _triage_whole_report(tmp_path, _ScriptedLLM(), store)

    assert all(f.triage.status is TriageStatus.TRIAGED for f in result.findings)
    skipped = [w for w in result.warnings if w.startswith("ChromaDB sorgusu atlandı")]
    assert skipped == ["ChromaDB sorgusu atlandı: ChromaDB kurulu değil"]


def test_triage_without_repo_id_skips_the_repo_scoped_lookup(tmp_path: Path) -> None:
    # The store refuses an empty `repo_id`; a hand-edited report must not crash `aegis triage`.
    report_path = _write_initial_report(tmp_path)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    for finding in data["findings"]:
        finding["metadata"]["repo_id"] = ""
    report_path.write_text(json.dumps(data), encoding="utf-8")
    store = _StubStore(similar=["must not be used"])
    llm = _ScriptedLLM()

    result = run_triage(
        AegisConfig(),
        TriageRequest(report_path=report_path, workspace_root=tmp_path),
        llm_client=llm,
        store=store,
        audit_log=AuditLog(tmp_path / ".aegis" / "audit"),
    )

    assert store.queries == []
    assert all(f.triage.status is TriageStatus.TRIAGED for f in result.findings)
    assert not any("must not be used" in p for p in llm.prompts)


def test_triage_without_the_source_files_makes_no_llm_call(tmp_path: Path) -> None:
    # D-P5: `aegis triage` from a directory that does not hold the scanned files (or a report
    # whose files were deleted) used to send an empty context to the LLM and cache the answer.
    report_path = _write_initial_report(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    audit = AuditLog(elsewhere / ".aegis" / "audit")
    store = _StubStore(similar=["must not be queried"])
    llm = _ScriptedLLM()

    result = run_triage(
        AegisConfig(),
        TriageRequest(report_path=report_path, workspace_root=elsewhere),
        llm_client=llm,
        store=store,
        audit_log=audit,
    )

    assert llm.prompts == []
    assert store.queries == []  # no similarity lookup for a finding that is not sent anywhere
    assert [f.triage.status for f in result.findings] == [TriageStatus.UNVERIFIED] * 2
    assert all("LLM çağrılmadı" in f.triage.rationale for f in result.findings)
    assert result.summary.by_verdict["unverified"] == 2
    records = audit.iter_records()
    assert len(records) == 2
    assert all(r["verdict"] is None and r["schema_ok"] is False for r in records)
    assert all(r["tokens"] == 0 and r["cost_usd"] == 0.0 for r in records)
    assert audit.latest_verified_by_fingerprint() == {}


# --- One warning for findings whose source could not be read --------------------------------------
_UNREADABLE_WARNING = (
    "{count} bulgunun kaynak kodu okunamadı; bu bulgular doğrulanamadı "
    "(dosya taşınmış/silinmiş olabilir ya da komut tarama kökünden çalıştırılmamış)."
)


def _unreadable_warnings(warnings: list[str]) -> list[str]:
    return [w for w in warnings if "kaynak kodu okunamadı" in w]


def _triage_in(root: Path, report_path: Path, llm: _FakeLLM) -> Any:
    root.mkdir(exist_ok=True)
    return run_triage(
        AegisConfig(),
        TriageRequest(report_path=report_path, workspace_root=root),
        llm_client=llm,
        store=DecisionStore(root / ".aegis" / "chroma", enabled=False),
        audit_log=AuditLog(root / ".aegis" / "audit"),
    )


def test_triage_from_the_wrong_directory_adds_one_counted_warning(tmp_path: Path) -> None:
    report_path = _write_initial_report(tmp_path)
    llm = _FakeLLM()

    result = _triage_in(tmp_path / "elsewhere", report_path, llm)

    assert llm.prompts == []
    assert [f.triage.status for f in result.findings] == [TriageStatus.UNVERIFIED] * 2
    assert result.warnings == [_UNREADABLE_WARNING.format(count=2)]


def test_the_warning_counts_only_unreadable_findings_and_leaks_neither_path_nor_code(
    tmp_path: Path,
) -> None:
    report_path = _write_initial_report(tmp_path)  # findings in app/db.py and app/auth.py
    partial = tmp_path / "partial"
    (partial / "app").mkdir(parents=True)
    (partial / "app" / "db.py").write_text("secret_marker = 1\n", encoding="utf-8")
    llm = _FakeLLM()

    result = _triage_in(partial, report_path, llm)

    status = {f.location.file: f.triage.status for f in result.findings}
    assert status == {"app/db.py": TriageStatus.TRIAGED, "app/auth.py": TriageStatus.UNVERIFIED}
    assert len(llm.prompts) == 1  # the finding with a readable source was still triaged
    assert result.warnings == [_UNREADABLE_WARNING.format(count=1)]
    # The counted findings are exactly those `triage_finding` answered without a request.
    assert [f.location.file for f in result.findings if "LLM çağrılmadı" in f.triage.rationale] == [
        "app/auth.py"
    ]
    leaked = ("db.py", "auth.py", "secret_marker", str(partial), str(tmp_path))
    assert not any(part in warning for warning in result.warnings for part in leaked)


def test_no_warning_when_every_source_could_be_read(tmp_path: Path) -> None:
    result = _triage_in(tmp_path, _write_initial_report(tmp_path), _FakeLLM())

    assert all(f.triage.status is TriageStatus.TRIAGED for f in result.findings)
    assert result.warnings == []


def test_other_warnings_of_the_report_are_kept_next_to_the_unreadable_one(tmp_path: Path) -> None:
    report_path = _write_initial_report(tmp_path)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    data["warnings"] = ["app/legacy.py: dosya 2 MB sınırını aştı, atlandı"]
    report_path.write_text(json.dumps(data), encoding="utf-8")

    result = _triage_in(tmp_path / "elsewhere", report_path, _FakeLLM())

    assert result.warnings == [
        "app/legacy.py: dosya 2 MB sınırını aştı, atlandı",
        _UNREADABLE_WARNING.format(count=2),
    ]


def test_triaging_a_report_again_replaces_the_earlier_unreadable_warning(tmp_path: Path) -> None:
    # The advice of the warning is "run it from the scan root": the report then still carries the
    # old count, which must not stay next to (or contradict) the result of the second run.
    first_pass = _triage_in(tmp_path / "elsewhere", _write_initial_report(tmp_path), _FakeLLM())
    again = tmp_path / "again.json"
    again.write_text(render_report(first_pass, ReportFormat.JSON), encoding="utf-8")
    assert _unreadable_warnings(json.loads(again.read_text(encoding="utf-8"))["warnings"]) != []

    partial = tmp_path / "partial"
    (partial / "app").mkdir(parents=True)
    (partial / "app" / "db.py").write_text("x = 1\n", encoding="utf-8")
    second_pass = _triage_in(partial, again, _FakeLLM())
    assert second_pass.warnings == [_UNREADABLE_WARNING.format(count=1)]

    again.write_text(render_report(second_pass, ReportFormat.JSON), encoding="utf-8")
    (tmp_path / "app").mkdir(exist_ok=True)
    third_pass = _triage_in(tmp_path, again, _FakeLLM())

    assert all(f.triage.status is TriageStatus.TRIAGED for f in third_pass.findings)
    assert third_pass.warnings == []


class _GarbageLLM:
    """Replies with no triage JSON, so every finding ends `unverified` after a real request."""

    model_id = "fake-garbage"

    def __init__(self) -> None:
        self.prompts: list[str] = []

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 1500
    ) -> LLMResult:
        self.prompts.append(user)
        return LLMResult(raw_text="not json", tokens_used=10, cost_usd=0.0)


def test_findings_that_are_unverified_for_another_reason_are_not_counted_as_unreadable(
    tmp_path: Path,
) -> None:
    llm = _GarbageLLM()

    result = _triage_in(tmp_path, _write_initial_report(tmp_path), llm)

    assert llm.prompts  # the sources were read and sent
    assert [f.triage.status for f in result.findings] == [TriageStatus.UNVERIFIED] * 2
    assert result.warnings == []


def _close_as_analyst(report: Path, root: Path, fingerprint: str) -> None:
    """Record an analyst verdict for `fingerprint` and write the report back (like the CLI)."""
    closed = run_triage(
        AegisConfig(),
        TriageRequest(
            report_path=report,
            workspace_root=root,
            fingerprint=fingerprint,
            verdict=Verdict.FALSE_POSITIVE,
        ),
        store=DecisionStore(root / ".aegis" / "chroma", enabled=False),
        audit_log=AuditLog(root / ".aegis" / "audit"),
    )
    report.write_text(render_report(closed, ReportFormat.JSON), encoding="utf-8")


def _report_triaged_from_the_wrong_directory_then_closed_by_the_analyst(tmp_path: Path) -> Path:
    """A report that still carries the old "N unreadable" warning although nothing is unverified."""
    first_pass = _triage_in(tmp_path / "elsewhere", _write_initial_report(tmp_path), _FakeLLM())
    report = tmp_path / "closed.json"
    report.write_text(render_report(first_pass, ReportFormat.JSON), encoding="utf-8")
    for finding in first_pass.findings:
        _close_as_analyst(report, tmp_path, finding.fingerprint)
    stale = json.loads(report.read_text(encoding="utf-8"))["warnings"]
    assert stale == [_UNREADABLE_WARNING.format(count=2)]  # an override leaves the report's text
    return report


def test_a_stale_unreadable_warning_is_dropped_when_nothing_is_left_to_triage(
    tmp_path: Path,
) -> None:
    report = _report_triaged_from_the_wrong_directory_then_closed_by_the_analyst(tmp_path)
    llm = _FakeLLM()

    result = _triage_in(tmp_path, report, llm)

    assert llm.prompts == []  # no pending finding: no client, no request
    assert result.warnings == []


def test_cli_triage_with_nothing_left_to_triage_does_not_repeat_a_stale_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report = _report_triaged_from_the_wrong_directory_then_closed_by_the_analyst(tmp_path)
    (tmp_path / "aegis.toml").write_text("[store]\nenabled = false\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    res = runner.invoke(app, ["triage", str(report), "--output", "out.json"])

    assert res.exit_code == 0
    assert res.stderr == ""
    assert json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))["warnings"] == []


# A hand-edited report can hold anything under `warnings`; it must not crash the run after the LLM
# was paid for (the stale-warning replacement and the renderers treat the entries as text).
@pytest.mark.parametrize(
    ("raw_warnings", "kept"),
    [
        pytest.param([None], [], id="null-entry"),
        pytest.param([123], [], id="number-entry"),
        pytest.param([{"a": 1}], [], id="object-entry"),
        pytest.param(["old note", None, 5, "other note"], ["old note", "other note"], id="mixed"),
    ],
)
def test_non_text_warning_entries_of_a_report_are_dropped_not_a_crash(
    tmp_path: Path, raw_warnings: list[Any], kept: list[str]
) -> None:
    report_path = _write_initial_report(tmp_path)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    data["warnings"] = raw_warnings
    report_path.write_text(json.dumps(data), encoding="utf-8")
    llm = _FakeLLM()

    result = _triage_in(tmp_path, report_path, llm)

    assert len(llm.prompts) == 2  # the whole report was triaged
    assert result.warnings == kept
    for fmt in (ReportFormat.JSON, ReportFormat.MD, ReportFormat.SARIF):
        assert render_report(result, fmt)


@pytest.mark.parametrize(
    "raw_warnings",
    [
        pytest.param("one long warning", id="text"),
        pytest.param({"a": "b"}, id="object"),
        pytest.param(5, id="number"),
        pytest.param(None, id="null"),
    ],
)
def test_a_report_whose_warnings_are_not_a_list_is_refused_before_any_llm_request(
    tmp_path: Path, raw_warnings: Any
) -> None:
    from aegis.domain.errors import ConfigError

    report_path = _write_initial_report(tmp_path)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    data["warnings"] = raw_warnings
    report_path.write_text(json.dumps(data), encoding="utf-8")
    llm = _FakeLLM()

    with pytest.raises(ConfigError, match="warnings") as excinfo:
        _triage_in(tmp_path, report_path, llm)

    assert excinfo.value.exit_code == 2
    assert llm.prompts == []
    assert not (tmp_path / ".aegis").exists()  # nothing was set up for a run that never started


def _invoke_cli_triage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    cwd: Path,
    args: list[str],
    report_warnings: list[str] | None = None,
) -> tuple[Any, _FakeLLM]:
    """Run `aegis triage <report built in tmp_path>` from `cwd` with a fake LLM and network on."""
    report_path = _write_initial_report(tmp_path)
    if report_warnings:
        data = json.loads(report_path.read_text(encoding="utf-8"))
        data["warnings"] = report_warnings
        report_path.write_text(json.dumps(data), encoding="utf-8")
    cwd.mkdir(exist_ok=True)
    (cwd / "aegis.toml").write_text("[store]\nenabled = false\n", encoding="utf-8")
    monkeypatch.chdir(cwd)
    monkeypatch.setattr("aegis.config._global_dotenv_path", lambda: tmp_path / "no-global.env")
    monkeypatch.setenv("AEGIS_ALLOW_NETWORK", "true")
    llm = _FakeLLM()
    monkeypatch.setattr("aegis.app.triage_pipeline.build_llm_client", lambda *a, **k: llm)
    return runner.invoke(app, ["triage", str(report_path), *args]), llm


def test_cli_triage_from_the_wrong_directory_explains_it_on_stderr_and_in_the_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    elsewhere = tmp_path / "elsewhere"

    res, llm = _invoke_cli_triage(
        tmp_path, monkeypatch, cwd=elsewhere, args=["--output", "updated.json"]
    )

    assert res.exit_code == 0
    assert llm.prompts == []
    warning = _UNREADABLE_WARNING.format(count=2)
    written = json.loads((elsewhere / "updated.json").read_text(encoding="utf-8"))
    assert written["warnings"] == [warning]
    assert written["summary"]["by_verdict"]["unverified"] == 2
    assert res.stderr.count(warning) == 1
    assert res.stderr.strip() == f"Uyarı: {warning}"  # nothing else is repeated
    assert "kaynak kodu okunamadı" not in res.stdout
    assert "Triyaj güncellendi: updated.json" in res.stdout


def test_cli_triage_with_readable_sources_prints_no_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    res, llm = _invoke_cli_triage(tmp_path, monkeypatch, cwd=tmp_path, args=[])

    assert res.exit_code == 0
    assert len(llm.prompts) == 2
    assert res.stderr == ""
    assert "kaynak kodu okunamadı" not in res.stdout


def test_cli_triage_does_not_repeat_other_report_warnings_on_stderr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    res, _ = _invoke_cli_triage(
        tmp_path,
        monkeypatch,
        cwd=tmp_path,
        args=[],
        report_warnings=["app/legacy.py: dosya 2 MB sınırını aştı, atlandı"],
    )

    assert res.exit_code == 0
    assert res.stderr == ""  # a warning of the report that this run did not produce stays silent


def test_cli_analyst_override_does_not_repeat_the_reports_old_unreadable_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    report_path = _write_initial_report(tmp_path)
    data = json.loads(report_path.read_text(encoding="utf-8"))
    data["warnings"] = [_UNREADABLE_WARNING.format(count=2)]
    report_path.write_text(json.dumps(data), encoding="utf-8")
    (tmp_path / "aegis.toml").write_text("[store]\nenabled = false\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    res = runner.invoke(
        app,
        ["triage", str(report_path), "--fingerprint", data["findings"][0]["fingerprint"]]
        + ["--verdict", "false_positive"],
    )

    assert res.exit_code == 0
    assert res.stderr == ""


class _MemoryCollection:
    """In-memory stand-in for the Chroma collection (id -> metadata)."""

    def __init__(self) -> None:
        self.metadata: dict[str, dict[str, Any]] = {}

    def count(self) -> int:
        return len(self.metadata)

    def upsert(self, *, ids: list[str], documents: list[str], metadatas: list[Any]) -> None:
        self.metadata.update(dict(zip(ids, metadatas, strict=True)))

    def get(self, *, ids: list[str], include: list[str] | None = None) -> dict[str, Any]:
        found = [i for i in ids if i in self.metadata]
        return {"ids": found, "metadatas": [self.metadata[i] for i in found]}

    def query(self, **kwargs: Any) -> dict[str, Any]:
        return {"documents": [[]]}


def test_a_later_llm_scan_does_not_overwrite_the_analyst_decision_in_the_index(
    tmp_path: Path,
) -> None:
    report_path = _write_initial_report(tmp_path)
    target = json.loads(report_path.read_text(encoding="utf-8"))["findings"][0]
    collection = _MemoryCollection()
    store = DecisionStore(tmp_path / ".aegis" / "chroma", enabled=True)
    store._collection = collection
    audit = AuditLog(tmp_path / ".aegis" / "audit")
    doc_id = f"{target['metadata']['repo_id']}:{target['fingerprint']}"

    run_triage(
        AegisConfig(),
        TriageRequest(
            report_path=report_path,
            workspace_root=tmp_path,
            fingerprint=target["fingerprint"],
            verdict=Verdict.FALSE_POSITIVE,
            rationale="Verified safe in middleware",
        ),
        store=store,
        audit_log=audit,
    )
    assert collection.metadata[doc_id]["model_id"] == "analyst"

    run_scan(  # the LLM triages the same finding and calls `upsert_findings` for it
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=tmp_path),
        backend=_FakeSemgrep(),
        llm_client=_ScriptedLLM(),
        store=store,
        audit_log=audit,
        scanned_at="2026-11-14T00:00:00Z",
    )

    assert collection.metadata[doc_id]["model_id"] == "analyst"
    assert collection.metadata[doc_id]["verdict"] == "false_positive"
    other = {k: v for k, v in collection.metadata.items() if k != doc_id}
    assert other and all(m["model_id"] == "fake-gpt-4o-mini" for m in other.values())
