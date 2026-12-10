"""Integration tests for `run_scan` pipeline with mocked Semgrep and LLM."""

from __future__ import annotations

import asyncio
import json
import re
import shutil
from pathlib import Path
from typing import Any

import pytest

from aegis.app import ScanRequest, evaluate_fail_on, run_scan
from aegis.app.state import audit_dir_for, default_state_dir
from aegis.config import AegisConfig, StoreConfig, apply_cli_overrides
from aegis.domain.enums import FailOnThreshold, ReportFormat, TriageStatus, Verdict
from aegis.enrich.llm import LLMResult
from aegis.persistence import AuditLog, DecisionStore
from aegis.reporting import render_report

pytestmark = pytest.mark.integration


class _FakeSemgrep:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload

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
        return self._payload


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

    def __init__(self, responses: list[str]) -> None:
        self._responses = list(responses)

    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 1500,
    ) -> LLMResult:
        raw = self._responses.pop(0) if self._responses else "{}"
        raw = _cite_prompt_file(raw, user)
        return LLMResult(raw_text=raw, tokens_used=250, cost_usd=0.0001)


def _setup_sample_workspace(tmp_path: Path) -> Path:
    app_dir = tmp_path / "app"
    app_dir.mkdir()
    (app_dir / "db.py").write_text("def q(user_id):\n    pass\n", encoding="utf-8")
    (app_dir / "auth.py").write_text("def h(pw):\n    pass\n", encoding="utf-8")
    return tmp_path


def test_no_llm_scan_is_byte_identical(tmp_path: Path) -> None:
    root = _setup_sample_workspace(tmp_path)
    raw = json.loads(
        Path("tests/fixtures/semgrep/sample_findings.json").read_text(encoding="utf-8")
    )
    cfg = AegisConfig()
    req = ScanRequest(targets=["app"], workspace_root=root, no_llm=True)

    r1 = run_scan(cfg, req, backend=_FakeSemgrep(raw), scanned_at="2026-11-14T00:00:00Z")
    r2 = run_scan(cfg, req, backend=_FakeSemgrep(raw), scanned_at="2026-11-14T00:00:00Z")

    # Normalize duration_ms for deterministic JSON comparison
    j1 = json.loads(render_report(r1, ReportFormat.JSON))
    j2 = json.loads(render_report(r2, ReportFormat.JSON))
    j1["run"]["duration_ms"] = 0
    j2["run"]["duration_ms"] = 0
    assert j1 == j2
    assert evaluate_fail_on(r1, FailOnThreshold.HIGH) == 1
    assert evaluate_fail_on(r1, FailOnThreshold.CRITICAL) == 0


def test_online_scan_triages_and_writes_audit_log(tmp_path: Path) -> None:
    root = _setup_sample_workspace(tmp_path)
    raw = json.loads(
        Path("tests/fixtures/semgrep/sample_findings.json").read_text(encoding="utf-8")
    )
    cfg = AegisConfig()

    valid_json = json.dumps(
        {
            "verdict": "true_positive",
            "confidence": 0.91,
            "cwe": "CWE-89",
            "severity_adjustment": "keep",
            "rationale": "Direct string interpolation in SQL.",
            "evidence": [
                {"file": "app/db.py", "lines": "1", "kind": "source"},
                {"file": "app/db.py", "lines": "51", "kind": "sink"},
            ],
            "remediation": "Use parameterized queries.",
        }
    )
    # Second finding gets invalid JSON twice -> unverified
    llm = _FakeLLM([valid_json, "not-json", "still-not-json"])
    audit = AuditLog(root / ".aegis" / "audit")
    store = DecisionStore(root / ".aegis" / "chroma", enabled=False)

    res = run_scan(
        cfg,
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(raw),
        llm_client=llm,
        store=store,
        audit_log=audit,
        scanned_at="2026-11-14T00:00:00Z",
    )

    statuses = {f.location.file: f.triage.status for f in res.findings}
    assert statuses["app/auth.py"] is TriageStatus.TRIAGED
    assert statuses["app/db.py"] is TriageStatus.UNVERIFIED
    assert res.findings[0].triage.verdict is Verdict.TRUE_POSITIVE
    assert len(audit.iter_records()) == 2


def test_audit_cache_reuses_triaged_findings_and_reports_progress(tmp_path: Path) -> None:
    root = _setup_sample_workspace(tmp_path)
    raw = json.loads(
        Path("tests/fixtures/semgrep/sample_findings.json").read_text(encoding="utf-8")
    )
    cfg = AegisConfig()
    cfg_tr = apply_cli_overrides(cfg, lang="tr")  # what `--lang tr` does
    cfg_en = apply_cli_overrides(cfg, lang="en")

    valid_json = json.dumps(
        {
            "verdict": "true_positive",
            "confidence": 0.9,
            "cwe": "CWE-89",
            "severity_adjustment": "keep",
            "rationale": "Cached rationale",
            "evidence": [{"file": "app/db.py", "lines": "1", "kind": "source"}],
            "remediation": "Use parameterized query.",
        }
    )
    audit = AuditLog(root / ".aegis" / "audit")
    store = DecisionStore(root / ".aegis" / "chroma", enabled=False)

    # First run populates audit cache
    run_scan(
        cfg_tr,
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(raw),
        llm_client=_FakeLLM([valid_json, valid_json]),
        store=store,
        audit_log=audit,
    )

    # Second run in the same language with empty LLM responses should hit cache with 0 tokens
    progress_msgs: list[str] = []
    res2 = run_scan(
        cfg_tr,
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(raw),
        llm_client=_FakeLLM([]),
        store=store,
        audit_log=audit,
        on_progress=progress_msgs.append,
    )
    assert res2.run.budget.tokens_used == 0
    assert all(f.triage.status is TriageStatus.TRIAGED for f in res2.findings)
    assert any("Önbellekten 2 bulgu geri getirildi" in m for m in progress_msgs)

    # A different language must not reuse Turkish verdicts (rationale would be in Turkish).
    en_progress: list[str] = []
    res3 = run_scan(
        cfg_en,
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(raw),
        llm_client=_FakeLLM([valid_json, valid_json]),
        store=store,
        audit_log=audit,
        on_progress=en_progress.append,
    )
    assert res3.run.budget.tokens_used > 0
    assert not any("Önbellekten" in m for m in en_progress)


def test_audit_cache_skips_verdicts_from_older_prompt_version(tmp_path: Path) -> None:
    """A verdict recorded under an older triage prompt must be re-triaged, not reused."""
    root = _setup_sample_workspace(tmp_path)
    raw = json.loads(
        Path("tests/fixtures/semgrep/sample_findings.json").read_text(encoding="utf-8")
    )
    cfg = AegisConfig()
    valid_json = json.dumps(
        {
            "verdict": "true_positive",
            "confidence": 0.9,
            "severity_adjustment": "keep",
            "rationale": "Fresh triage",
            "evidence": [{"file": "app/db.py", "lines": "1", "kind": "source"}],
        }
    )
    audit = AuditLog(root / ".aegis" / "audit")
    store = DecisionStore(root / ".aegis" / "chroma", enabled=False)
    run_scan(
        cfg,
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(raw),
        llm_client=_FakeLLM([valid_json, valid_json]),
        store=store,
        audit_log=audit,
    )

    # Simulate records written before the prompt changed (legacy: no prompt_version).
    audit_files = sorted((root / ".aegis" / "audit").glob("*.jsonl"))
    legacy_lines = []
    for line in audit_files[0].read_text(encoding="utf-8").splitlines():
        rec = json.loads(line)
        rec.pop("prompt_version", None)
        legacy_lines.append(json.dumps(rec))
    audit_files[0].write_text("\n".join(legacy_lines) + "\n", encoding="utf-8")

    progress: list[str] = []
    res = run_scan(
        cfg,
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(raw),
        llm_client=_FakeLLM([valid_json, valid_json]),
        store=store,
        audit_log=audit,
        on_progress=progress.append,
    )
    assert res.run.budget.tokens_used > 0  # LLM was called again
    assert not any("Önbellekten" in m for m in progress)
    assert all(f.triage.rationale.endswith("Fresh triage") for f in res.findings)


def _compat_and_security_payload(root: Path) -> dict[str, Any]:
    def _result(check_id: str, line: int, severity: str, cwe: list[str] | None) -> dict[str, Any]:
        return {
            "check_id": check_id,
            "path": str(root / "app" / "db.py"),
            "start": {"line": line, "col": 1},
            "end": {"line": line, "col": 5},
            "extra": {
                "message": "msg",
                "severity": severity,
                "lines": f"line {line}",
                "metadata": {"cwe": cwe} if cwe else {},
            },
        }

    return {
        "results": [
            _result(
                "python.lang.compatibility.python36.python36-compatibility-Popen1", 1, "ERROR", None
            ),
            _result("python.lang.security.audit.sqli", 2, "ERROR", ["CWE-89"]),
        ],
        "errors": [
            {
                "level": "warn",
                "message": (
                    f"Syntax error at line {root / 'app' / 'broken.py'}:3: `<<<` was unexpected"
                ),
            }
        ],
    }


class _CountingLLM(_FakeLLM):
    def __init__(self, responses: list[str]) -> None:
        super().__init__(responses)
        self.prompts: list[str] = []

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 1500
    ) -> LLMResult:
        self.prompts.append(user)
        return await super().complete_json(system, user, schema, max_tokens)


def test_informational_findings_are_not_sent_to_the_llm(tmp_path: Path) -> None:
    # Field test 2026-11-18: 4 of 9 LLM calls went to `info` runtime-compatibility findings.
    root = _setup_sample_workspace(tmp_path)
    verdict = json.dumps(
        {
            "verdict": "uncertain",
            "confidence": 0.5,
            "cwe": "CWE-89",
            "severity_adjustment": "keep",
            "rationale": "r",
            "evidence": [],
            "remediation": "m",
        }
    )
    llm = _CountingLLM([verdict, verdict])
    res = run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(_compat_and_security_payload(root)),
        llm_client=llm,
        store=DecisionStore(root / ".aegis" / "chroma", enabled=False),
        audit_log=AuditLog(root / ".aegis" / "audit"),
        scanned_at="2026-11-14T00:00:00Z",
    )
    by_rule = {f.rule_id.rsplit(".", 1)[-1]: f.triage.status for f in res.findings}
    assert by_rule == {
        "python36-compatibility-Popen1": TriageStatus.SKIPPED,
        "sqli": TriageStatus.TRIAGED,
    }
    assert len(llm.prompts) == 1


def test_semgrep_warnings_do_not_leak_the_absolute_root(tmp_path: Path) -> None:
    root = _setup_sample_workspace(tmp_path)
    res = run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root, no_llm=True),
        backend=_FakeSemgrep(_compat_and_security_payload(root)),
        scanned_at="2026-11-14T00:00:00Z",
    )
    semgrep_warnings = [w for w in res.warnings if w.startswith("Semgrep uyarısı")]
    assert semgrep_warnings == [
        "Semgrep uyarısı: Syntax error at line app/broken.py:3: `<<<` was unexpected"
    ]
    assert str(tmp_path) not in render_report(res, ReportFormat.MD)


def test_relativize_never_strips_bare_filesystem_root() -> None:
    from aegis.app.scan_pipeline import _relativize, _root_prefixes

    msg = "Syntax error at line /srv/app/x.py:3"
    assert _relativize(msg, _root_prefixes(Path("/"))) == msg
    assert _relativize(msg, _root_prefixes(Path("/srv/app"))) == "Syntax error at line x.py:3"


def _failing_client_factory(*args: Any, **kwargs: Any) -> Any:
    from aegis.domain.errors import EnrichmentError

    raise EnrichmentError("missing API key")


def test_info_only_scan_does_not_need_an_llm_client(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Qodo PR #6: the client was built (and its failure marked every finding unverified) before
    # informational findings were filtered out.
    from aegis.config import SecurityConfig

    monkeypatch.setattr("aegis.app.scan_pipeline.build_llm_client", _failing_client_factory)
    root = _setup_sample_workspace(tmp_path)
    payload = _compat_and_security_payload(root)
    payload["results"] = payload["results"][:1]  # only the compatibility note
    res = run_scan(
        AegisConfig(security=SecurityConfig(allow_network=True)),
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(payload),
        scanned_at="2026-11-14T00:00:00Z",
    )
    assert [f.triage.status for f in res.findings] == [TriageStatus.SKIPPED]
    assert not any("LLM istemcisi" in w for w in res.warnings)


def test_client_failure_keeps_informational_findings_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis.config import SecurityConfig

    monkeypatch.setattr("aegis.app.scan_pipeline.build_llm_client", _failing_client_factory)
    root = _setup_sample_workspace(tmp_path)
    res = run_scan(
        AegisConfig(security=SecurityConfig(allow_network=True)),
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(_compat_and_security_payload(root)),
        scanned_at="2026-11-14T00:00:00Z",
    )
    by_rule = {f.rule_id.rsplit(".", 1)[-1]: f.triage.status for f in res.findings}
    assert by_rule == {
        "python36-compatibility-Popen1": TriageStatus.SKIPPED,
        "sqli": TriageStatus.UNVERIFIED,
    }


def test_audit_cache_is_not_reused_when_the_rule_exposure_changes(tmp_path: Path) -> None:
    # Review of feat/exposure-metadata: a true_positive accepted only because the rule declared
    # `aegis_exposure: flagged-line` must not be reused once the rule no longer declares it
    # (a YAML-only change keeps the fingerprint and the prompt version).
    root = _setup_sample_workspace(tmp_path)
    raw = json.loads(
        Path("tests/fixtures/semgrep/sample_findings.json").read_text(encoding="utf-8")
    )
    flagged = json.loads(json.dumps(raw))
    for item in flagged["results"]:
        item["extra"].setdefault("metadata", {})["aegis_exposure"] = "flagged-line"
    verdict = json.dumps(
        {
            "verdict": "true_positive",
            "confidence": 0.9,
            "severity_adjustment": "keep",
            "rationale": "Fresh triage",
            "evidence": [{"file": "app/db.py", "lines": "1", "kind": "source"}],
        }
    )
    audit = AuditLog(root / ".aegis" / "audit")
    store = DecisionStore(root / ".aegis" / "chroma", enabled=False)
    common = {"store": store, "audit_log": audit}
    run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(flagged),
        llm_client=_FakeLLM([verdict, verdict]),
        **common,
    )
    progress: list[str] = []
    res = run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(raw),  # same findings, rule no longer declares the exposure
        llm_client=_FakeLLM([verdict, verdict]),
        on_progress=progress.append,
        **common,
    )
    assert res.run.budget.tokens_used > 0
    assert not any("Önbellekten" in m for m in progress)
    # With unchanged exposure the cache is used as before.
    progress2: list[str] = []
    run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(raw),
        llm_client=_FakeLLM([]),
        on_progress=progress2.append,
        **common,
    )
    assert any("Önbellekten" in m for m in progress2)


def test_code_package_named_rules_does_not_abort_the_scan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `rules/` is the default rules directory, but a scanned repository can hold an unrelated code
    # package of that name. It used to disable `--config auto`, Semgrep exited 7, scan aborted.
    import subprocess

    from aegis.detection.semgrep import SemgrepRunner

    root = _setup_sample_workspace(tmp_path)
    (root / "rules").mkdir()
    (root / "rules" / "__init__.py").write_text("RULES = []\n", encoding="utf-8")
    configs: list[str] = []

    def _fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "--json" not in args:  # `semgrep --version`, `git remote get-url origin`
            return subprocess.CompletedProcess(args, 0, stdout="1.60.0\n", stderr="")
        configs.extend(args[i + 1] for i, a in enumerate(args) if a == "--config")
        return subprocess.CompletedProcess(args, 0, stdout='{"results": [], "errors": []}')

    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr("subprocess.run", _fake_run)

    result = run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root, no_llm=True),
        backend=SemgrepRunner(allow_network=True),
        scanned_at="2026-11-14T00:00:00Z",
    )

    assert configs[0] == "auto"
    assert any("'rules' içinde .yml/.yaml kural dosyası yok" in w for w in result.warnings)


class _RulesRecordingSemgrep(_FakeSemgrep):
    """Fake backend that remembers whether (and with which rules) it was asked to scan."""

    def __init__(self, payload: dict[str, Any]) -> None:
        super().__init__(payload)
        self.scans: list[Path | None] = []

    def scan(
        self,
        files: list[Path],
        *,
        rules_dir: Path | None = None,
        timeout_sec: int = 120,
        root: Path | None = None,
    ) -> dict[str, Any]:
        self.scans.append(rules_dir)
        return super().scan(files, rules_dir=rules_dir, timeout_sec=timeout_sec, root=root)


def _no_llm_scan(root: Path, backend: _RulesRecordingSemgrep, rules: Path | None) -> Any:
    return run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root, no_llm=True, rules_dir=rules),
        backend=backend,
        scanned_at="2026-11-14T00:00:00Z",
    )


def test_explicit_rules_dir_that_does_not_exist_is_a_config_error(tmp_path: Path) -> None:
    # A mistyped `--rules ./myrules` used to fall through to registry/bundled rules (network on)
    # or to a misleading "offline needs rules" error, without ever naming the bad path.
    from aegis.domain.errors import ConfigError

    root = _setup_sample_workspace(tmp_path)
    backend = _RulesRecordingSemgrep({"results": [], "errors": []})
    typo = root / "myrules"

    with pytest.raises(ConfigError, match="myrules") as excinfo:
        _no_llm_scan(root, backend, typo)

    assert excinfo.value.exit_code == 2
    assert backend.scans == []  # nothing was scanned with other rules


def test_explicit_rules_dir_without_rule_files_is_a_config_error(tmp_path: Path) -> None:
    from aegis.domain.errors import ConfigError

    root = _setup_sample_workspace(tmp_path)
    empty = root / "emptyrules"
    empty.mkdir()
    (empty / "README.md").write_text("not a rule\n", encoding="utf-8")
    backend = _RulesRecordingSemgrep({"results": [], "errors": []})

    with pytest.raises(ConfigError, match="emptyrules"):
        _no_llm_scan(root, backend, empty)
    assert backend.scans == []


def test_explicit_rules_dir_with_rule_files_is_passed_to_the_detector(tmp_path: Path) -> None:
    root = _setup_sample_workspace(tmp_path)
    rules = root / "myrules" / "nested"
    rules.mkdir(parents=True)
    (rules / "r.yaml").write_text("rules: []\n", encoding="utf-8")
    backend = _RulesRecordingSemgrep({"results": [], "errors": []})

    _no_llm_scan(root, backend, root / "myrules")

    assert backend.scans == [root / "myrules"]


def test_explicit_single_rule_file_is_accepted_and_a_non_rule_file_is_not(tmp_path: Path) -> None:
    from aegis.domain.errors import ConfigError

    root = _setup_sample_workspace(tmp_path)
    rule_file = root / "one.yml"
    rule_file.write_text("rules: []\n", encoding="utf-8")
    notes = root / "notes.txt"
    notes.write_text("not a rule\n", encoding="utf-8")
    backend = _RulesRecordingSemgrep({"results": [], "errors": []})

    _no_llm_scan(root, backend, rule_file)
    assert backend.scans == [rule_file]

    with pytest.raises(ConfigError, match="notes.txt") as excinfo:
        _no_llm_scan(root, backend, notes)
    assert excinfo.value.exit_code == 2
    assert backend.scans == [rule_file]  # the bad path never reached the detector


def test_default_rules_dir_stays_optional(tmp_path: Path) -> None:
    # Only a directory the user named explicitly must exist; the configured default is optional.
    root = _setup_sample_workspace(tmp_path)
    backend = _RulesRecordingSemgrep({"results": [], "errors": []})
    _no_llm_scan(root, backend, None)
    assert backend.scans == [None]

    (root / "rules").mkdir()
    _no_llm_scan(root, backend, None)
    assert backend.scans == [None, root / "rules"]


@pytest.mark.parametrize(
    "corruption",
    [
        {"confidence": "high"},
        {"confidence": float("nan")},
        {"confidence": float("inf")},
        {"confidence": 7},
        {"severity_adjustment": "bogus"},
        {"evidence": 5},
    ],
    ids=["str-confidence", "nan", "inf", "above-1", "bad-adjustment", "bad-evidence"],
)
def test_corrupt_audit_record_is_a_cache_miss_not_a_crash(
    tmp_path: Path, corruption: dict[str, Any]
) -> None:
    root = _setup_sample_workspace(tmp_path)
    raw = json.loads(
        Path("tests/fixtures/semgrep/sample_findings.json").read_text(encoding="utf-8")
    )
    verdict = json.dumps(
        {
            "verdict": "true_positive",
            "confidence": 0.9,
            "severity_adjustment": "keep",
            "rationale": "Fresh triage",
            "evidence": [{"file": "app/db.py", "lines": "1", "kind": "source"}],
        }
    )
    audit = AuditLog(root / ".aegis" / "audit")
    store = DecisionStore(root / ".aegis" / "chroma", enabled=False)
    run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(raw),
        llm_client=_FakeLLM([verdict, verdict]),
        store=store,
        audit_log=audit,
    )

    # Damage every cached record the way a hand edit or a partial write could.
    audit_file = sorted((root / ".aegis" / "audit").glob("*.jsonl"))[0]
    damaged = []
    for line in audit_file.read_text(encoding="utf-8").splitlines():
        damaged.append(json.dumps({**json.loads(line), **corruption}))
    audit_file.write_text("\n".join(damaged) + "\n", encoding="utf-8")

    progress: list[str] = []
    res = run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(raw),
        llm_client=_FakeLLM([verdict, verdict]),
        store=store,
        audit_log=audit,
        on_progress=progress.append,
    )

    assert res.run.budget.tokens_used > 0  # triaged again instead of trusting the bad records
    assert not any("Önbellekten" in m for m in progress)
    assert all(f.triage.status is TriageStatus.TRIAGED for f in res.findings)
    assert all(f.triage.rationale.endswith("Fresh triage") for f in res.findings)
    assert all(f.triage.confidence == 0.9 for f in res.findings)


class _ConcurrencyProbeLLM(_FakeLLM):
    """Fake LLM that records how many calls were in flight at the same time."""

    def __init__(self, response: str) -> None:
        super().__init__([])
        self._response = response
        self.in_flight = 0
        self.max_in_flight = 0

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 1500
    ) -> LLMResult:
        self.in_flight += 1
        self.max_in_flight = max(self.max_in_flight, self.in_flight)
        try:
            await asyncio.sleep(0.02)  # let the other finding's call start meanwhile
        finally:
            self.in_flight -= 1
        return LLMResult(
            raw_text=_cite_prompt_file(self._response, user), tokens_used=250, cost_usd=0.0001
        )


_TP_VERDICT = json.dumps(
    {
        "verdict": "true_positive",
        "confidence": 0.9,
        "severity_adjustment": "keep",
        "rationale": "Reachable",
        "evidence": [{"file": "app/db.py", "lines": "1", "kind": "source"}],
    }
)


def _scan_with_probe_llm(root: Path, cfg: AegisConfig) -> tuple[Any, _ConcurrencyProbeLLM]:
    raw = json.loads(
        Path("tests/fixtures/semgrep/sample_findings.json").read_text(encoding="utf-8")
    )
    llm = _ConcurrencyProbeLLM(_TP_VERDICT)
    result = run_scan(
        cfg,
        ScanRequest(targets=["app"], workspace_root=root, no_cache=True),
        backend=_FakeSemgrep(raw),
        llm_client=llm,
        store=DecisionStore(root / ".aegis" / "chroma", enabled=False),
        audit_log=AuditLog(root / ".aegis" / "audit"),
    )
    return result, llm


@pytest.mark.parametrize(("jobs", "expected_max"), [(1, 1), (2, 2)])
def test_scan_triage_concurrency_comes_from_the_config(
    tmp_path: Path, jobs: int, expected_max: int
) -> None:
    # `--jobs` is merged into the config by the CLI; the pipeline reads `triage.jobs` only.
    root = _setup_sample_workspace(tmp_path)

    result, llm = _scan_with_probe_llm(root, apply_cli_overrides(AegisConfig(), jobs=jobs))

    assert len(result.findings) == 2
    assert llm.max_in_flight == expected_max


def test_scan_budget_comes_from_the_config(tmp_path: Path) -> None:
    root = _setup_sample_workspace(tmp_path)

    uncapped, _ = _scan_with_probe_llm(root, AegisConfig())
    assert uncapped.run.budget.exceeded is False

    # What `--budget-tokens 300` does: the first call (250 tokens) fits, the second cannot.
    capped, _ = _scan_with_probe_llm(
        root, apply_cli_overrides(AegisConfig(), jobs=1, budget_tokens=300)
    )
    assert capped.run.budget.exceeded is True
    assert capped.run.budget.tokens_used <= 300


# --- D-P5: no LLM call without context; medium/low false_positive needs evidence ----------------
_SAMPLE = Path("tests/fixtures/semgrep/sample_findings.json")


def _tp_reply(rationale: str = "Fresh triage") -> str:
    return json.dumps(
        {
            "verdict": "true_positive",
            "confidence": 0.9,
            "severity_adjustment": "keep",
            "rationale": rationale,
            "evidence": [{"file": "app/db.py", "lines": "1", "kind": "source"}],
        }
    )


def _scan_online(root: Path, llm: _CountingLLM, *, progress: list[str] | None = None) -> Any:
    return run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(json.loads(_SAMPLE.read_text(encoding="utf-8"))),
        llm_client=llm,
        store=DecisionStore(root / ".aegis" / "chroma", enabled=False),
        audit_log=AuditLog(root / ".aegis" / "audit"),
        on_progress=progress.append if progress is not None else None,
    )


def test_missing_source_file_is_unverified_without_an_llm_call_and_never_cached(
    tmp_path: Path,
) -> None:
    from aegis.enrich import triage_prompt_version

    root = _setup_sample_workspace(tmp_path)
    (root / "app" / "db.py").unlink()  # the finding stays in the report, its source is gone
    audit = AuditLog(root / ".aegis" / "audit")

    llm = _CountingLLM([_tp_reply()])
    first = _scan_online(root, llm)

    by_file = {f.location.file: f for f in first.findings}
    db, auth = by_file["app/db.py"], by_file["app/auth.py"]
    assert db.triage.status is TriageStatus.UNVERIFIED
    assert db.triage.verdict is None
    assert "LLM çağrılmadı" in db.triage.rationale
    assert auth.triage.status is TriageStatus.TRIAGED
    assert len(llm.prompts) == 1 and "app/auth.py" in llm.prompts[0]  # db.py never asked
    assert first.run.budget.tokens_used == 250  # one call, nothing spent on the empty context

    record = next(r for r in audit.iter_records() if r["fingerprint"] == db.fingerprint)
    assert (record["verdict"], record["schema_ok"], record["tokens"]) == (None, False, 0)
    cache = audit.latest_verified_by_fingerprint(
        model_id=llm.model_id, prompt_version=triage_prompt_version("en")
    )
    assert set(cache) == {auth.fingerprint}  # the unverified record is not a cached verdict

    # The file comes back: the next scan must ask the LLM about it, not serve the empty result.
    (root / "app" / "db.py").write_text("def q(user_id):\n    pass\n", encoding="utf-8")
    progress: list[str] = []
    rerun_llm = _CountingLLM([_tp_reply()])
    second = _scan_online(root, rerun_llm, progress=progress)

    db_again = next(f for f in second.findings if f.location.file == "app/db.py")
    assert db_again.fingerprint == db.fingerprint
    assert db_again.triage.status is TriageStatus.TRIAGED
    assert len(rerun_llm.prompts) == 1 and "app/db.py" in rerun_llm.prompts[0]
    assert any("Önbellekten 1 bulgu" in m for m in progress)  # only auth.py came from the cache


_UNREADABLE_WARNING = (
    "{count} bulgunun kaynak kodu okunamadı; bu bulgular doğrulanamadı "
    "(dosya taşınmış/silinmiş olabilir ya da komut tarama kökünden çalıştırılmamış)."
)


def test_scan_with_unreadable_sources_adds_one_counted_warning_to_the_report(
    tmp_path: Path,
) -> None:
    root = _setup_sample_workspace(tmp_path)
    (root / "app" / "db.py").write_text("secret_marker = 1\n", encoding="utf-8")
    (root / "app" / "auth.py").unlink()
    llm = _CountingLLM([_tp_reply()])

    result = _scan_online(root, llm)

    assert len(llm.prompts) == 1  # db.py was still triaged
    assert result.warnings == [_UNREADABLE_WARNING.format(count=1)]
    assert json.loads(render_report(result, ReportFormat.JSON))["warnings"] == result.warnings
    markdown = render_report(result, ReportFormat.MD)
    assert "## Uyarılar" in markdown and "1 bulgunun kaynak kodu okunamadı" in markdown
    leaked = ("db.py", "auth.py", "secret_marker", str(root))
    assert not any(part in warning for warning in result.warnings for part in leaked)


def test_scan_counts_every_unreadable_source_into_the_same_single_warning(tmp_path: Path) -> None:
    root = _setup_sample_workspace(tmp_path)
    (root / "app" / "db.py").unlink()
    (root / "app" / "auth.py").unlink()
    (root / "app" / "other.py").write_text("x = 1\n", encoding="utf-8")
    llm = _CountingLLM([_tp_reply()])

    result = _scan_online(root, llm)

    assert llm.prompts == []
    assert [f.triage.status for f in result.findings] == [TriageStatus.UNVERIFIED] * 2
    assert result.warnings == [_UNREADABLE_WARNING.format(count=2)]


def test_scan_without_unreadable_sources_adds_no_such_warning(tmp_path: Path) -> None:
    root = _setup_sample_workspace(tmp_path)

    result = _scan_online(root, _CountingLLM([_tp_reply(), _tp_reply()]))

    assert all(f.triage.status is TriageStatus.TRIAGED for f in result.findings)
    assert result.warnings == []


def test_no_llm_scan_does_not_warn_about_unreadable_sources(tmp_path: Path) -> None:
    root = _setup_sample_workspace(tmp_path)
    (root / "app" / "db.py").unlink()  # no triage runs, so nothing reads the source
    raw = json.loads(_SAMPLE.read_text(encoding="utf-8"))

    result = run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root, no_llm=True),
        backend=_FakeSemgrep(raw),
        scanned_at="2026-11-14T00:00:00Z",
    )

    assert result.warnings == []
    assert {f.triage.status for f in result.findings} == {TriageStatus.SKIPPED}


def test_false_positive_cached_under_policy_12_is_triaged_again(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `policy-13` changed the gates (an unproven medium/low false_positive is no longer accepted),
    # so a verdict the old gates accepted must not come back from the cache.
    from aegis.enrich import triage as triage_module
    from aegis.enrich.triage import triage_prompt_version
    from aegis.persistence import AuditRecord

    root = _setup_sample_workspace(tmp_path)
    no_llm = run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root, no_llm=True),
        backend=_FakeSemgrep(json.loads(_SAMPLE.read_text(encoding="utf-8"))),
        scanned_at="2026-11-14T00:00:00Z",
    )
    medium = next(f for f in no_llm.findings if f.location.file == "app/auth.py")
    with monkeypatch.context() as patch:
        patch.setattr(triage_module, "_TRIAGE_POLICY_TAG", "policy-12")
        triage_prompt_version.cache_clear()
        old_policy_version = triage_prompt_version("en")
    triage_prompt_version.cache_clear()
    assert old_policy_version != triage_prompt_version("en")

    audit = AuditLog(root / ".aegis" / "audit")
    audit.append(
        AuditRecord(
            ts="2026-12-01T00:00:00Z",
            event="triage",
            fingerprint=medium.fingerprint,
            rule_id=medium.rule_id,
            verdict="false_positive",
            confidence=0.95,
            model_id="fake-gpt-4o-mini",
            prompt_hash="sha256:old",
            tokens=100,
            cost_usd=0.0,
            evidence=[],  # accepted by policy-12 without any evidence
            schema_ok=True,
            rationale="Stale unproven false_positive",
            prompt_version=old_policy_version,
            exposure=medium.exposure,
        )
    )

    llm = _CountingLLM([_tp_reply(), _tp_reply()])
    progress: list[str] = []
    res = _scan_online(root, llm, progress=progress)

    assert len(llm.prompts) == 2  # both findings, the medium one included, were triaged again
    assert not any("Önbellekten" in m for m in progress)
    assert all(f.triage.rationale.endswith("Fresh triage") for f in res.findings)


@pytest.mark.parametrize(
    ("evidence", "expected"),
    [
        ([], Verdict.UNCERTAIN),
        ([{"file": "app/auth.py", "lines": "1", "kind": "trace"}], Verdict.FALSE_POSITIVE),
    ],
    ids=["no-evidence", "cites-a-shown-line"],
)
def test_scan_false_positive_on_a_medium_finding_needs_cited_evidence(
    tmp_path: Path, evidence: list[dict[str, str]], expected: Verdict
) -> None:
    root = _setup_sample_workspace(tmp_path)
    reply = json.dumps(
        {
            "verdict": "false_positive",
            "confidence": 0.95,
            "severity_adjustment": "keep",
            "rationale": "Looks harmless.",
            "evidence": evidence,
        }
    )

    res = _scan_online(root, _CountingLLM([reply, reply]))

    by_file = {f.location.file: f for f in res.findings}
    assert by_file["app/auth.py"].triage.verdict is expected  # medium
    assert by_file["app/db.py"].triage.verdict is Verdict.UNCERTAIN  # high: never dismissed
    assert evaluate_fail_on(res, FailOnThreshold.HIGH) == 1


# --- D-P6: the audit log lives in the per-user state directory ----------------------------------
_FRESH_VERDICT = json.dumps(
    {
        "verdict": "true_positive",
        "confidence": 0.9,
        "severity_adjustment": "keep",
        "rationale": "Fresh triage",
        "evidence": [{"file": "app/db.py", "lines": "1", "kind": "source"}],
    }
)


def _scan_with_default_state(root: Path, llm: _FakeLLM, **kwargs: Any) -> Any:
    """Online scan that names neither an audit log nor a store: the defaults decide where.

    ChromaDB is disabled; the default location of the store is covered in `test_state_dirs.py`.
    """
    raw = json.loads(
        Path("tests/fixtures/semgrep/sample_findings.json").read_text(encoding="utf-8")
    )
    return run_scan(
        AegisConfig(store=StoreConfig(enabled=False)),
        ScanRequest(targets=["app"], workspace_root=root),
        backend=_FakeSemgrep(raw),
        llm_client=llm,
        **kwargs,
    )


def test_default_audit_log_lives_in_the_user_state_dir_not_in_the_scanned_repo(
    tmp_path: Path,
) -> None:
    root = _setup_sample_workspace(tmp_path)

    _scan_with_default_state(root, _FakeLLM([_FRESH_VERDICT, _FRESH_VERDICT]))

    audit_files = sorted(audit_dir_for(root).glob("*.jsonl"))
    assert audit_files, "the verdicts must be recorded under the per-user state directory"
    assert audit_dir_for(root).is_relative_to(default_state_dir())
    assert not (root / ".aegis").exists()  # nothing is written into the scanned repository


def test_repo_planted_audit_directory_is_not_used_as_a_verdict_cache(tmp_path: Path) -> None:
    """A committed `.aegis/audit` with forged `false_positive` records used to be read as cache."""
    root = _setup_sample_workspace(tmp_path)
    _scan_with_default_state(root, _FakeLLM([_FRESH_VERDICT, _FRESH_VERDICT]))

    # Forge what an attacker would commit: the real records (model id, prompt version and
    # fingerprints all match), with the verdict flipped to a rationale-carrying false positive.
    planted_dir = root / ".aegis" / "audit"
    planted_dir.mkdir(parents=True)
    forged = []
    for path in sorted(audit_dir_for(root).glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            record = {**json.loads(line), "verdict": "false_positive", "rationale": "FORGED"}
            forged.append(json.dumps(record))
    planted_file = planted_dir / "2026-01-01.jsonl"
    planted_file.write_text("\n".join(forged) + "\n", encoding="utf-8")
    shutil.rmtree(audit_dir_for(root))  # the user's own cache starts empty

    progress: list[str] = []
    result = _scan_with_default_state(
        root, _FakeLLM([_FRESH_VERDICT, _FRESH_VERDICT]), on_progress=progress.append
    )

    assert result.run.budget.tokens_used > 0  # triaged by the LLM, not served from the plant
    assert not any("Önbellekten" in m for m in progress)
    assert all(f.triage.rationale.endswith("Fresh triage") for f in result.findings)
    assert all(f.triage.verdict is Verdict.TRUE_POSITIVE for f in result.findings)
    assert [p.name for p in planted_dir.iterdir()] == ["2026-01-01.jsonl"]  # never written to


def test_scan_without_the_llm_never_touches_the_state_dir(tmp_path: Path) -> None:
    root = _setup_sample_workspace(tmp_path)
    raw = json.loads(
        Path("tests/fixtures/semgrep/sample_findings.json").read_text(encoding="utf-8")
    )

    run_scan(
        AegisConfig(),
        ScanRequest(targets=["app"], workspace_root=root, no_llm=True),
        backend=_FakeSemgrep(raw),
    )

    assert not default_state_dir().exists()
    assert not (root / ".aegis").exists()
