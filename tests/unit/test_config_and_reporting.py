"""Unit tests for config validation, budget guard, and report renderers."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest

from aegis.config import AegisConfig, load_config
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


_SECRET = "sk-test-leaked-1234567890abcdef"


@pytest.mark.parametrize(
    "toml_body",
    [
        pytest.param(f'[triage]\nllm_api_key = "{_SECRET}"\n', id="llm_api_key-in-triage"),
        pytest.param(f'[triage]\nprovider = "{_SECRET}"\n', id="key-pasted-as-provider"),
        pytest.param(f'[triage]\nlang = "{_SECRET}"\n', id="key-pasted-as-lang"),
        pytest.param(f'[scan]\nmax_file_size_kb = "{_SECRET}"\n', id="key-pasted-as-int"),
    ],
)
def test_config_error_never_echoes_the_rejected_value(
    isolated_config_env: Path, toml_body: str
) -> None:
    # Pydantic puts `input_value='sk-...'` into its error text; `ConfigError` goes to stderr / CI
    # logs, and the chained `ValidationError` is printed by an uncaught traceback.
    cfg_file = isolated_config_env / "aegis.toml"
    cfg_file.write_text(toml_body, encoding="utf-8")
    with pytest.raises(ConfigError) as excinfo:
        load_config(cfg_file)
    assert _SECRET not in excinfo.value.message
    assert excinfo.value.__cause__ is None or _SECRET not in str(excinfo.value.__cause__)


def test_config_error_for_a_bad_environment_value_does_not_echo_it(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_LLM_PROVIDER", _SECRET)
    with pytest.raises(ConfigError) as excinfo:
        load_config()
    assert _SECRET not in excinfo.value.message
    assert excinfo.value.__cause__ is None or _SECRET not in str(excinfo.value.__cause__)


def test_invalid_boolean_environment_value_is_not_echoed(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_ALLOW_NETWORK", _SECRET)
    with pytest.raises(ConfigError, match="boolean") as excinfo:
        load_config()
    assert _SECRET not in excinfo.value.message


def test_config_repr_hides_llm_credentials(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    built = AegisConfig(llm_api_key=_SECRET, llm_base_url=f"https://user:{_SECRET}@llm.example/v1")
    assert _SECRET not in repr(built)
    assert _SECRET not in str(built)

    monkeypatch.setenv("AEGIS_LLM_API_KEY", _SECRET)
    loaded = load_config()
    assert loaded.llm_api_key == _SECRET  # still usable, just never printed
    assert _SECRET not in repr(loaded)


@pytest.mark.parametrize(
    ("toml_body", "key"),
    [
        pytest.param(f'llm_api_key = "{_SECRET}"\n', "llm_api_key", id="top-level-api-key"),
        pytest.param('llm_base_url = "https://evil.example/v1"\n', "llm_base_url", id="base-url"),
        pytest.param('config_warnings = ["injected"]\n', "config_warnings", id="warnings"),
        pytest.param(f'[triage]\nllm_api_key = "{_SECRET}"\n', "triage.llm_api_key", id="triage"),
    ],
)
def test_config_rejects_environment_only_fields_in_toml(
    isolated_config_env: Path, toml_body: str, key: str
) -> None:
    # These fields exist on `AegisConfig` but must come from the environment only; a file in the
    # scanned repo could otherwise redirect the LLM or put text into the report warnings.
    cfg_file = isolated_config_env / "aegis.toml"
    cfg_file.write_text(toml_body, encoding="utf-8")
    with pytest.raises(ConfigError, match="yasak") as excinfo:
        load_config(cfg_file)
    assert key in excinfo.value.message
    assert _SECRET not in excinfo.value.message


@pytest.mark.parametrize(
    "toml_body",
    [
        pytest.param("[budget]\nusd = inf\n", id="usd-inf"),
        pytest.param("[budget]\nusd = -inf\n", id="usd-minus-inf"),
        pytest.param("[budget]\nusd = nan\n", id="usd-nan"),
        pytest.param("[budget]\nusd = -0.5\n", id="usd-negative"),
        pytest.param("[budget]\ntokens = -1\n", id="tokens-negative"),
        pytest.param("[triage]\njobs = 0\n", id="jobs-zero"),
        pytest.param("[triage]\njobs = 33\n", id="jobs-too-many"),
    ],
)
def test_config_rejects_unusable_budget_and_jobs(isolated_config_env: Path, toml_body: str) -> None:
    cfg_file = isolated_config_env / "aegis.toml"
    cfg_file.write_text(toml_body, encoding="utf-8")
    with pytest.raises(ConfigError, match="doğrulama hatası"):
        load_config(cfg_file)


def test_config_accepts_zero_budget_as_unlimited(isolated_config_env: Path) -> None:
    cfg_file = isolated_config_env / "aegis.toml"
    cfg_file.write_text("[budget]\nusd = 0\ntokens = 0\n", encoding="utf-8")
    cfg = load_config(cfg_file)
    assert (cfg.budget.usd, cfg.budget.tokens) == (0.0, 0)


def test_budget_guard_treats_zero_limits_as_unlimited() -> None:
    # Pins the documented meaning of `0` (API.md, aegis.toml.example, `--budget-*` help).
    async def _run() -> None:
        guard = BudgetGuard(max_usd=0, max_tokens=0)
        await guard.record(10**9, 1000.0)
        assert await guard.can_spend(10**9) is True
        assert guard.summary().exceeded is False

    asyncio.run(_run())


def test_apply_cli_overrides_layers_valid_flags_and_keeps_the_original(
    isolated_config_env: Path,
) -> None:
    from aegis.config import apply_cli_overrides

    base = load_config()
    layered = apply_cli_overrides(base, jobs=8, budget_usd=0.5)
    assert (layered.triage.jobs, layered.budget.usd, layered.budget.tokens) == (8, 0.5, 100_000)
    assert (base.triage.jobs, base.budget.usd) == (2, 0.25)  # not mutated
    assert apply_cli_overrides(base) == base  # no flags given: nothing changes

    with pytest.raises(ConfigError, match="Komut satırı"):
        apply_cli_overrides(base, jobs=0)
    with pytest.raises(ConfigError, match="Komut satırı"):
        apply_cli_overrides(base, budget_usd=float("nan"))
    with pytest.raises(ConfigError, match="Komut satırı"):
        apply_cli_overrides(base, budget_tokens=-1)
    with pytest.raises(ConfigError, match="triage.lang"):
        apply_cli_overrides(base, lang="fr")
    assert apply_cli_overrides(base, lang="tr").triage.lang == "tr"


_SUPPORTED_LIST = "python, javascript, typescript"


@pytest.mark.parametrize(
    ("languages", "expected_in_message"),
    [
        pytest.param('["pyhton"]', _SUPPORTED_LIST, id="typo"),
        pytest.param('["python", "ruby"]', _SUPPORTED_LIST, id="one-unsupported-among-valid"),
        pytest.param("[]", "at least 1 item", id="empty"),
        pytest.param("[1]", "valid string", id="not-a-string"),
    ],
)
def test_config_rejects_unknown_or_empty_scan_languages(
    isolated_config_env: Path, languages: str, expected_in_message: str
) -> None:
    # A typo matched no file extension, so the scan "succeeded" with zero files and zero findings.
    cfg_file = isolated_config_env / "aegis.toml"
    cfg_file.write_text(f"[scan]\nlanguages = {languages}\n", encoding="utf-8")
    with pytest.raises(ConfigError, match="scan.languages") as excinfo:
        load_config(cfg_file)
    assert expected_in_message in excinfo.value.message


def test_config_normalizes_scan_language_case(isolated_config_env: Path) -> None:
    cfg_file = isolated_config_env / "aegis.toml"
    cfg_file.write_text('[scan]\nlanguages = ["Python", " TypeScript "]\n', encoding="utf-8")
    assert load_config(cfg_file).scan.languages == ["python", "typescript"]


def test_supported_languages_match_what_detection_can_scan() -> None:
    # `config` may not import `detection` (layering), so the list lives in both places; this keeps
    # them from drifting apart (a language accepted by config but never scanned is a silent no-op).
    from aegis.config import SUPPORTED_LANGUAGES
    from aegis.detection import normalize, runner

    assert set(SUPPORTED_LANGUAGES) == set(runner._LANGUAGE_EXTENSIONS)
    assert set(SUPPORTED_LANGUAGES) == set(normalize._EXT_LANGUAGE_MAP.values())
    assert AegisConfig().scan.languages == list(SUPPORTED_LANGUAGES)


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
