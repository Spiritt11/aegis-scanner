"""Unit tests for the Typer CLI (`aegis.cli`)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aegis import __version__
from aegis.cli import app
from aegis.domain.enums import ScanMode, Severity
from aegis.domain.errors import ScannerError
from aegis.domain.models import (
    BudgetSummary,
    Finding,
    FindingMetadata,
    Location,
    RunMetadata,
    ScanResult,
    ScanSummary,
)

pytestmark = pytest.mark.unit
runner = CliRunner()


def _sample_result() -> ScanResult:
    meta = FindingMetadata(
        semgrep_version="1.60.0", scanned_at="2026-11-14T00:00:00Z", repo_id="r1"
    )
    f = Finding(
        fingerprint="sha256:1",
        rule_id="py.sqli",
        title="SQLi",
        severity=Severity.HIGH,
        language="python",
        location=Location(file="app/db.py", start_line=10, end_line=10),
        message="SQLi",
        metadata=meta,
    )
    return ScanResult(
        run=RunMetadata(
            started_at="2026-11-14T00:00:00Z",
            duration_ms=5,
            target="src",
            mode=ScanMode.NO_LLM,
            semgrep_version="1.60.0",
            budget=BudgetSummary(),
        ),
        summary=ScanSummary(
            total=1,
            by_severity={"critical": 0, "high": 1, "medium": 0, "low": 0},
            by_verdict={
                "true_positive": 0,
                "false_positive": 0,
                "uncertain": 0,
                "skipped": 1,
                "unverified": 0,
            },
        ),
        findings=[f],
    )


def test_cli_version_handles_missing_semgrep(monkeypatch: pytest.MonkeyPatch) -> None:
    def _raise(self: object) -> str:
        raise ScannerError("Semgrep yok")

    monkeypatch.setattr("aegis.cli.SemgrepRunner.get_version", _raise)
    res = runner.invoke(app, ["version"])
    assert res.exit_code == 0
    assert f"aegis {__version__}" in res.stdout
    assert "kurulu değil" in res.stdout


def test_cli_config_validate_and_show(tmp_path: Path) -> None:
    cfg = tmp_path / "aegis.toml"
    cfg.write_text('[scan]\ntargets = ["src"]\n', encoding="utf-8")

    res_val = runner.invoke(app, ["config", "validate", "--config", str(cfg)])
    assert res_val.exit_code == 0
    assert "geçerli" in res_val.stdout

    res_show = runner.invoke(app, ["config", "show", "--config", str(cfg)])
    assert res_show.exit_code == 0
    assert '"targets"' in res_show.stdout

    missing = tmp_path / "missing.toml"
    res_err = runner.invoke(app, ["config", "validate", "--config", str(missing)])
    assert res_err.exit_code == 2


@pytest.mark.parametrize("field", ["llm_api_key", "provider"])
def test_cli_config_error_does_not_echo_a_key_written_into_aegis_toml(
    isolated_config_env: Path, field: str
) -> None:
    secret = "sk-test-leaked-1234567890abcdef"
    cfg = isolated_config_env / "aegis.toml"
    cfg.write_text(f'[triage]\n{field} = "{secret}"\n', encoding="utf-8")

    res = runner.invoke(app, ["config", "validate", "--config", str(cfg)])
    assert res.exit_code == 2
    assert secret not in res.output


def test_cli_rules_and_audit_prune(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)

    res_missing = runner.invoke(app, ["rules", "list"])
    assert res_missing.exit_code == 0
    assert "Özel kural dizini yok" in res_missing.stdout

    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "custom.yml").write_text("rules: []\n", encoding="utf-8")
    res_list = runner.invoke(app, ["rules", "list", "--rules", str(rules_dir)])
    assert res_list.exit_code == 0
    assert "custom.yml" in res_list.stdout

    res_bad_date = runner.invoke(app, ["audit", "prune", "--before", "not-a-date"])
    assert res_bad_date.exit_code == 2

    res_prune = runner.invoke(app, ["audit", "prune", "--before", "2026-11-15"])
    assert res_prune.exit_code == 0
    assert "Silinen audit dosyası: 0" in res_prune.stdout


def test_cli_rules_list_and_validate_ignore_a_directory_named_like_a_rule_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `rglob("*")` plus a suffix check counted the directory `sub.yml` as a rule file, and
    # `rules validate` crashed reading it. Both commands use the one detection helper now.
    monkeypatch.chdir(tmp_path)
    rules_dir = tmp_path / "rules"
    (rules_dir / "sub.yml").mkdir(parents=True)
    (rules_dir / "sub.yml" / "inner.yaml").write_text("rules: []\n", encoding="utf-8")
    (rules_dir / "real.yml").write_text("rules: []\n", encoding="utf-8")
    (rules_dir / "notes.txt").write_text("not a rule\n", encoding="utf-8")

    res_list = runner.invoke(app, ["rules", "list", "--rules", str(rules_dir)])
    res_validate = runner.invoke(app, ["rules", "validate", "--rules", str(rules_dir)])

    assert res_list.exit_code == 0
    listed = res_list.stdout.splitlines()
    assert sorted(Path(line).name for line in listed) == ["inner.yaml", "real.yml"]
    assert res_validate.exit_code == 0, res_validate.output
    assert "2 kural dosyası doğrulandı." in res_validate.stdout


def test_cli_scan_writes_output_and_enforces_fail_on(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("aegis.cli.run_scan", lambda cfg, req, **kwargs: _sample_result())
    out_file = tmp_path / "reports" / "out.json"

    res = runner.invoke(
        app,
        [
            "scan",
            "src",
            "--no-llm",
            "--format",
            "json",
            "--fail-on",
            "high",
            "--output",
            str(out_file),
        ],
    )
    assert res.exit_code == 1
    assert out_file.exists()
    assert '"rule_id": "py.sqli"' in out_file.read_text(encoding="utf-8")


def test_cli_index_stats_and_clear(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    res_stats = runner.invoke(app, ["index", "stats"])
    assert res_stats.exit_code == 0
    assert "exists" in res_stats.stdout

    res_clear = runner.invoke(app, ["index", "clear"])
    assert res_clear.exit_code == 0
    assert "temizlendi" in res_clear.stdout


def _index_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, store_enabled: bool = True
) -> tuple[Path, Path, Path]:
    """Config + existing index dir + audit dir holding one verdict record."""
    monkeypatch.delenv("AEGIS_STORE_PATH", raising=False)
    store_dir = tmp_path / "chroma"
    store_dir.mkdir()
    (store_dir / "index.bin").write_bytes(b"existing index")
    config = tmp_path / "aegis.toml"
    config.write_text(
        f'[store]\npath = "{store_dir}"\nenabled = {str(store_enabled).lower()}\n',
        encoding="utf-8",
    )
    audit_dir = tmp_path / "audit"
    audit_dir.mkdir()
    record = {"fingerprint": "sha256:a", "verdict": "true_positive", "repo_id": "r1"}
    (audit_dir / "2026-11-14.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")
    return config, store_dir, audit_dir


def test_cli_index_rebuild_with_no_audit_records_keeps_index_and_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A wrong/empty --audit-dir used to delete the index and report "0 kayıt" with exit 0.
    config, store_dir, _ = _index_project(tmp_path, monkeypatch)
    empty_audit = tmp_path / "wrong-audit-dir"

    res = runner.invoke(
        app, ["index", "rebuild", "--config", str(config), "--audit-dir", str(empty_audit)]
    )

    assert res.exit_code == 2
    assert "Uyarı" in res.stderr
    assert "yeniden inşa edildi" not in res.stdout
    assert (store_dir / "index.bin").read_bytes() == b"existing index"


def test_cli_index_rebuild_with_disabled_store_keeps_index_and_exits_2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, store_dir, audit_dir = _index_project(tmp_path, monkeypatch, store_enabled=False)

    res = runner.invoke(
        app, ["index", "rebuild", "--config", str(config), "--audit-dir", str(audit_dir)]
    )

    assert res.exit_code == 2
    assert "devre dışı" in res.stderr
    assert (store_dir / "index.bin").read_bytes() == b"existing index"


class _RebuildClient:
    """Minimal ChromaDB client for `index rebuild`: hands out one scripted collection."""

    def __init__(self, collection: object) -> None:
        self._collection = collection

    def get_or_create_collection(self, *, name: str) -> object:
        return self._collection


def test_cli_index_rebuild_reports_the_rebuilt_record_count(
    chromadb_installed: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _Collection:
        def __init__(self) -> None:
            self.ids: list[str] = []

        def upsert(self, *, ids: list[str], **_: object) -> None:
            self.ids = ids

    collection = _Collection()
    monkeypatch.setattr(
        "aegis.persistence.decision_store._open_client", lambda path: _RebuildClient(collection)
    )
    config, store_dir, audit_dir = _index_project(tmp_path, monkeypatch)

    res = runner.invoke(
        app, ["index", "rebuild", "--config", str(config), "--audit-dir", str(audit_dir)]
    )

    assert res.exit_code == 0
    assert "1 kayıt" in res.stdout
    assert collection.ids == ["r1:sha256:a"]
    assert not (store_dir / "index.bin").exists()  # the new directory replaced the old one
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("chroma")) == ["chroma"]


def test_cli_index_rebuild_without_chromadb_fails_and_keeps_index(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `EnrichmentError.exit_code` is 0: the failed rebuild used to print "Hata" and exit 0,
    # after the old index had already been deleted.
    config, store_dir, audit_dir = _index_project(tmp_path, monkeypatch)
    monkeypatch.setitem(sys.modules, "chromadb", None)  # makes `import chromadb` raise ImportError

    res = runner.invoke(
        app, ["index", "rebuild", "--config", str(config), "--audit-dir", str(audit_dir)]
    )

    assert res.exit_code == 1
    assert "kurulu değil" in res.stderr
    assert (store_dir / "index.bin").read_bytes() == b"existing index"


def test_cli_index_rebuild_write_failure_exits_nonzero_and_keeps_index(
    chromadb_installed: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    class _BrokenCollection:
        def upsert(self, **_: object) -> None:
            raise RuntimeError("disk full")

    monkeypatch.setattr(
        "aegis.persistence.decision_store._open_client",
        lambda path: _RebuildClient(_BrokenCollection()),
    )
    config, store_dir, audit_dir = _index_project(tmp_path, monkeypatch)

    res = runner.invoke(
        app, ["index", "rebuild", "--config", str(config), "--audit-dir", str(audit_dir)]
    )

    assert res.exit_code == 1
    assert "yazımı başarısız" in res.stderr
    assert (store_dir / "index.bin").read_bytes() == b"existing index"
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("chroma")) == ["chroma"]


def test_cli_index_clear_with_disabled_store_deletes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    config, store_dir, _ = _index_project(tmp_path, monkeypatch, store_enabled=False)

    res = runner.invoke(app, ["index", "clear", "--config", str(config)])

    assert res.exit_code == 0
    assert "silinmedi" in res.stdout
    assert (store_dir / "index.bin").read_bytes() == b"existing index"


def test_resolve_targets_exclude_tests(tmp_path: Path) -> None:
    from aegis.detection.runner import resolve_targets

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "src" / "app.test.ts").write_text("test('x', () => {})\n", encoding="utf-8")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text("def test_x(): pass\n", encoding="utf-8")

    with_tests = resolve_targets(["."], workspace_root=tmp_path, exclude_tests=False)
    assert len(with_tests.files) == 3

    without_tests = resolve_targets(["."], workspace_root=tmp_path, exclude_tests=True)
    assert [f.name for f in without_tests.files] == ["app.py"]


def test_resolve_targets_keeps_explicit_test_targets(tmp_path: Path) -> None:
    from aegis.detection.runner import resolve_targets

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("x = 1\n", encoding="utf-8")
    (tmp_path / "src" / "test_helper.py").write_text("y = 2\n", encoding="utf-8")
    (tmp_path / "tests" / "unit").mkdir(parents=True)
    (tmp_path / "tests" / "test_app.py").write_text("def test_x(): pass\n", encoding="utf-8")
    (tmp_path / "tests" / "unit" / "test_b.py").write_text("def test_y(): pass\n", encoding="utf-8")

    explicit_file = resolve_targets(
        ["tests/test_app.py"], workspace_root=tmp_path, exclude_tests=True
    )
    assert [f.name for f in explicit_file.files] == ["test_app.py"]

    explicit_dir = resolve_targets(["tests"], workspace_root=tmp_path, exclude_tests=True)
    assert sorted(f.name for f in explicit_dir.files) == ["test_app.py", "test_b.py"]

    nested_dir = resolve_targets(["tests/unit"], workspace_root=tmp_path, exclude_tests=True)
    assert [f.name for f in nested_dir.files] == ["test_b.py"]

    # Discovered test files under a non-test target are still excluded,
    # but an explicitly named one is kept even when its parent is also a target.
    mixed = resolve_targets(
        [".", "src/test_helper.py"], workspace_root=tmp_path, exclude_tests=True
    )
    assert sorted(f.name for f in mixed.files) == ["app.py", "test_helper.py"]

    # User-configured excludes still apply to explicit targets.
    user_excluded = resolve_targets(
        ["tests"], workspace_root=tmp_path, exclude=["unit"], exclude_tests=True
    )
    assert [f.name for f in user_excluded.files] == ["test_app.py"]


def test_cli_scan_forwards_exclude_tests(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: dict[str, object] = {}

    def _fake_run_scan(cfg: object, req: object, **kwargs: object) -> ScanResult:
        captured["exclude_tests"] = getattr(req, "exclude_tests", None)
        captured["exclude_vendor"] = getattr(req, "exclude_vendor", None)
        return _sample_result()

    monkeypatch.setattr("aegis.cli.run_scan", _fake_run_scan)
    res = runner.invoke(
        app, ["scan", "src", "--no-llm", "--exclude-tests", "--exclude-vendor", "--quiet"]
    )
    assert res.exit_code == 0
    assert captured["exclude_tests"] is True
    assert captured["exclude_vendor"] is True

    res_inc = runner.invoke(app, ["scan", "src", "--no-llm", "--include-tests", "--quiet"])
    assert res_inc.exit_code == 0
    assert captured["exclude_tests"] is False

    res_def = runner.invoke(app, ["scan", "src", "--no-llm", "--quiet"])
    assert res_def.exit_code == 0
    assert captured["exclude_tests"] is None


def _capture_scan(monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """Replace `run_scan` with a stub that records the `(config, request)` the CLI built."""
    captured: dict[str, Any] = {}

    def _fake_run_scan(cfg: Any, req: Any, **kwargs: object) -> ScanResult:
        captured["cfg"] = cfg
        captured["req"] = req
        return _sample_result()

    monkeypatch.setattr("aegis.cli.run_scan", _fake_run_scan)
    return captured


def _effective_limits(captured: dict[str, Any]) -> tuple[float, int, int]:
    """(usd, tokens, jobs) the scan pipeline would use: read from the config it was handed."""
    cfg = captured["cfg"]
    return cfg.budget.usd, cfg.budget.tokens, cfg.triage.jobs


@pytest.mark.parametrize(
    "flags",
    [
        pytest.param(["--budget-usd", "-1"], id="negative-usd"),
        pytest.param(["--budget-usd", "-0.01"], id="slightly-negative-usd"),
        pytest.param(["--budget-usd", "nan"], id="nan-usd"),
        pytest.param(["--budget-usd", "inf"], id="inf-usd"),
        pytest.param(["--budget-usd", "-inf"], id="minus-inf-usd"),
        pytest.param(["--budget-tokens", "-5"], id="negative-tokens"),
        pytest.param(["--jobs", "0"], id="jobs-zero"),
        pytest.param(["--jobs", "-1"], id="jobs-negative"),
        pytest.param(["--jobs", "33"], id="jobs-too-many"),
    ],
)
def test_cli_scan_rejects_unusable_limits(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch, flags: list[str]
) -> None:
    # `BudgetGuard` reads `max <= 0` as "no limit" and NaN fails every comparison, so a negative or
    # NaN budget silently removed the cost cap; `--jobs` was clamped by `max(1, jobs)`.
    captured = _capture_scan(monkeypatch)

    res = runner.invoke(app, ["scan", "src", "--no-llm", "--quiet", *flags])

    assert res.exit_code == 2
    assert "Hata:" in res.output
    assert not captured, "the scan must not start with an unusable limit"


def test_cli_scan_applies_valid_limits_with_cli_over_toml_over_default(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured = _capture_scan(monkeypatch)

    assert runner.invoke(app, ["scan", "src", "--no-llm", "--quiet"]).exit_code == 0
    assert _effective_limits(captured) == (0.25, 100_000, 2)  # built-in defaults

    cfg_file = isolated_config_env / "aegis.toml"
    cfg_file.write_text(
        "[budget]\nusd = 1.5\ntokens = 2000\n[triage]\njobs = 3\n", encoding="utf-8"
    )
    assert runner.invoke(app, ["scan", "src", "--no-llm", "--quiet"]).exit_code == 0
    assert _effective_limits(captured) == (1.5, 2000, 3)  # aegis.toml beats the defaults

    res = runner.invoke(
        app, ["scan", "src", "--no-llm", "--quiet", "--budget-usd", "0.5", "--jobs", "8"]
    )
    assert res.exit_code == 0
    assert _effective_limits(captured) == (0.5, 2000, 8)  # a flag beats aegis.toml; others defer


def test_cli_scan_accepts_zero_budget_meaning_unlimited(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `0` has always meant "no limit" (`BudgetGuard`); it is documented, not an error.
    captured = _capture_scan(monkeypatch)

    res = runner.invoke(
        app, ["scan", "src", "--no-llm", "--quiet", "--budget-usd", "0", "--budget-tokens", "0"]
    )

    assert res.exit_code == 0
    assert _effective_limits(captured)[:2] == (0.0, 0)


@pytest.mark.parametrize("lang", ["fr", "TR", "", "turkish"])
def test_cli_scan_rejects_unknown_lang(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch, lang: str
) -> None:
    # `--lang` was a free string: anything but exactly "tr" silently meant English.
    captured = _capture_scan(monkeypatch)

    res = runner.invoke(app, ["scan", "src", "--no-llm", "--quiet", "--lang", lang])

    assert res.exit_code == 2
    assert "triage.lang" in res.output
    assert not captured


def test_cli_scan_lang_flag_beats_config(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured = _capture_scan(monkeypatch)
    (isolated_config_env / "aegis.toml").write_text('[triage]\nlang = "tr"\n', encoding="utf-8")

    def _effective_lang() -> str:
        return str(captured["cfg"].triage.lang)

    assert runner.invoke(app, ["scan", "src", "--no-llm", "--quiet"]).exit_code == 0
    assert _effective_lang() == "tr"
    assert runner.invoke(app, ["scan", "src", "--no-llm", "--quiet", "--lang", "en"]).exit_code == 0
    assert _effective_lang() == "en"


def test_cli_scan_with_unknown_configured_language_fails_instead_of_scanning_nothing(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured = _capture_scan(monkeypatch)
    (isolated_config_env / "aegis.toml").write_text(
        '[scan]\nlanguages = ["pyhton"]\n', encoding="utf-8"
    )

    res = runner.invoke(app, ["scan", "src", "--no-llm", "--quiet"])

    assert res.exit_code == 2
    assert "scan.languages" in res.output
    assert "python, javascript, typescript" in res.output
    assert not captured


def test_cli_triage_rejects_out_of_range_jobs(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: list[object] = []
    monkeypatch.setattr("aegis.cli.run_triage", lambda cfg, req: called.append(req))

    res = runner.invoke(app, ["triage", "report.json", "--jobs", "0"])

    assert res.exit_code == 2
    assert "Hata:" in res.output
    assert not called


def test_cli_triage_jobs_flag_reaches_the_config(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[tuple[Any, Any]] = []

    def _fake_run_triage(cfg: Any, req: Any) -> ScanResult:
        seen.append((cfg, req))
        return _sample_result()

    monkeypatch.setattr("aegis.cli.run_triage", _fake_run_triage)
    report = isolated_config_env / "report.json"
    report.write_text("{}", encoding="utf-8")

    assert runner.invoke(app, ["triage", str(report)]).exit_code == 0
    assert runner.invoke(app, ["triage", str(report), "--jobs", "5"]).exit_code == 0

    assert [cfg.triage.jobs for cfg, _ in seen] == [2, 5]  # default, then the flag
    assert not hasattr(seen[0][1], "jobs")  # the request no longer carries a second, raw copy


def test_resolve_targets_exclude_vendor(tmp_path: Path) -> None:
    from aegis.detection.runner import resolve_targets

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "main.js").write_text("const x = 1;\n", encoding="utf-8")
    (tmp_path / "src" / "htmx.min.js").write_text("/* min */\n", encoding="utf-8")
    (tmp_path / "web" / "static" / "vendor").mkdir(parents=True)
    (tmp_path / "web" / "static" / "vendor" / "alpine.js").write_text(
        "var a=1;\n", encoding="utf-8"
    )

    with_vendor = resolve_targets(["."], workspace_root=tmp_path, exclude_vendor=False)
    assert len(with_vendor.files) == 3

    without_vendor = resolve_targets(["."], workspace_root=tmp_path, exclude_vendor=True)
    assert [f.name for f in without_vendor.files] == ["main.js"]


def test_load_config_uses_global_dotenv_fallback(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis.config import load_config

    work = tmp_path / "repo"
    work.mkdir()
    (work / ".env").write_text("AEGIS_LLM_MODEL=local-model\n", encoding="utf-8")

    global_env = tmp_path / "global.env"
    global_env.write_text(
        "AEGIS_LLM_MODEL=global-model\nAEGIS_ALLOW_NETWORK=true\n",
        encoding="utf-8",
    )

    monkeypatch.chdir(work)
    monkeypatch.delenv("AEGIS_LLM_MODEL", raising=False)
    monkeypatch.delenv("AEGIS_ALLOW_NETWORK", raising=False)
    monkeypatch.setattr("aegis.config._global_dotenv_path", lambda: global_env)

    cfg = load_config()
    assert cfg.triage.model == "local-model"
    assert cfg.security.allow_network is True


def test_cli_scan_uses_configured_report_output_when_flag_omitted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.chdir(tmp_path)
    cfg_path = tmp_path / "aegis.toml"
    cfg_path.write_text('[report]\nformat = "json"\noutput = "reports/aegis"\n', encoding="utf-8")
    monkeypatch.setattr("aegis.cli.run_scan", lambda cfg, req, **kwargs: _sample_result())

    res = runner.invoke(app, ["scan", "src", "--config", str(cfg_path), "--no-llm"])
    assert res.exit_code == 0
    expected = tmp_path / "reports" / "aegis.json"
    assert expected.exists()
    assert '"rule_id": "py.sqli"' in expected.read_text(encoding="utf-8")


_UNREADABLE_WARNING = (
    "3 bulgunun kaynak kodu okunamadı; bu bulgular doğrulanamadı "
    "(dosya taşınmış/silinmiş olabilir ya da komut tarama kökünden çalıştırılmamış)."
)


def _scan_result_with_warnings(warnings: list[str]) -> ScanResult:
    result = _sample_result()
    result.warnings = warnings
    return result


@pytest.mark.parametrize("quiet", [False, True], ids=["default", "quiet"])
def test_cli_scan_json_on_stdout_stays_pure_and_the_unreadable_warning_goes_to_stderr(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch, quiet: bool
) -> None:
    result = _scan_result_with_warnings(["other warning", _UNREADABLE_WARNING])
    monkeypatch.setattr("aegis.cli.run_scan", lambda cfg, req, **kwargs: result)
    quiet_flag = ["--quiet"] if quiet else []

    res = runner.invoke(app, ["scan", "src", "--format", "json", *quiet_flag])

    assert res.exit_code == 0
    assert json.loads(res.stdout)["warnings"] == ["other warning", _UNREADABLE_WARNING]
    assert res.stderr.count(_UNREADABLE_WARNING) == 1
    assert res.stderr.strip() == f"Uyarı: {_UNREADABLE_WARNING}"  # the other warning is not echoed


def test_cli_scan_stdout_is_exactly_the_rendered_report_whatever_goes_to_stderr(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis.domain.enums import ReportFormat
    from aegis.reporting import render_report

    result = _scan_result_with_warnings([_UNREADABLE_WARNING])
    monkeypatch.setattr("aegis.cli.run_scan", lambda cfg, req, **kwargs: result)

    res = runner.invoke(app, ["scan", "src", "--format", "json"])

    assert res.stdout == render_report(result, ReportFormat.JSON) + "\n"
    assert res.stderr == f"Uyarı: {_UNREADABLE_WARNING}\n"


def test_cli_scan_without_the_unreadable_warning_prints_nothing_on_stderr(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _scan_result_with_warnings(["Semgrep uyarısı: something else"])
    monkeypatch.setattr("aegis.cli.run_scan", lambda cfg, req, **kwargs: result)

    res = runner.invoke(app, ["scan", "src", "--no-llm", "--format", "json"])

    assert res.exit_code == 0
    assert res.stderr == ""


def test_cli_scan_warns_about_unreadable_sources_even_when_fail_on_fails_the_run(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    result = _scan_result_with_warnings([_UNREADABLE_WARNING])
    monkeypatch.setattr("aegis.cli.run_scan", lambda cfg, req, **kwargs: result)

    res = runner.invoke(app, ["scan", "src", "--format", "json", "--fail-on", "high"])

    assert res.exit_code == 1
    assert res.stderr.count(_UNREADABLE_WARNING) == 1


def test_version_is_consistent_across_package_metadata() -> None:
    # Release check: pyproject, `aegis.__version__` and the report default must agree.
    import tomllib

    from aegis.domain.models import ScanResult

    root = Path(__file__).resolve().parents[2]
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    default = ScanResult.__dataclass_fields__["tool_version"].default
    assert project["version"] == __version__ == default


def _old_audit_file(directory: Path) -> Path:
    directory.mkdir(parents=True)
    old = directory / "2020-01-01.jsonl"
    old.write_text('{"fingerprint": "sha256:a"}\n', encoding="utf-8")
    return old


def test_cli_audit_prune_defaults_to_the_state_dir_and_leaves_a_repo_dot_aegis_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis.app.state import audit_dir_for

    monkeypatch.chdir(tmp_path)
    in_state = _old_audit_file(audit_dir_for(tmp_path.resolve()))
    in_repo = _old_audit_file(tmp_path / ".aegis" / "audit")

    res = runner.invoke(app, ["audit", "prune", "--before", "2026-01-01"])

    assert res.exit_code == 0
    assert "Silinen audit dosyası: 1" in res.stdout
    assert not in_state.exists()
    assert in_repo.exists()  # the repository's own directory is not Aegis's state


def test_cli_audit_prune_audit_dir_flag_still_names_the_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis.app.state import audit_dir_for

    monkeypatch.chdir(tmp_path)
    in_state = _old_audit_file(audit_dir_for(tmp_path.resolve()))
    explicit = _old_audit_file(tmp_path / "my-audit")

    res = runner.invoke(
        app, ["audit", "prune", "--before", "2026-01-01", "--audit-dir", "my-audit"]
    )

    assert res.exit_code == 0
    assert not explicit.exists()
    assert in_state.exists()


def test_cli_index_rebuild_reads_the_state_dir_audit_log_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis.app.state import audit_dir_for

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("AEGIS_STORE_PATH", raising=False)
    planted = tmp_path / ".aegis" / "audit"
    planted.mkdir(parents=True)
    record = {"fingerprint": "sha256:a", "verdict": "false_positive", "repo_id": "r1"}
    (planted / "2026-01-01.jsonl").write_text(json.dumps(record) + "\n", encoding="utf-8")

    res = runner.invoke(app, ["index", "rebuild"])

    # The planted log is not the default input: the (empty) state-dir log is what was looked at.
    assert res.exit_code == 2
    assert str(audit_dir_for(tmp_path.resolve())) in res.stderr


def test_cli_scan_with_mistyped_rules_dir_exits_2_and_names_the_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.py").write_text("x = 1\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    res = runner.invoke(app, ["scan", "app.py", "--no-llm", "--rules", "./myrules", "--quiet"])

    assert res.exit_code == 2
    assert "myrules" in res.stderr
