"""Unit tests for SemgrepRunner (subprocess mock) and LLM clients (httpx mock)."""

from __future__ import annotations

import asyncio
import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest

from aegis.detection.semgrep import SemgrepRunner
from aegis.domain.enums import Severity, TriageStatus
from aegis.domain.errors import EnrichmentError, ScannerError
from aegis.domain.models import Finding, FindingMetadata, Location
from aegis.enrich.budget import BudgetGuard
from aegis.enrich.llm import (
    AnthropicClient,
    OllamaClient,
    OpenAICompatibleClient,
    RequestPacer,
    _parse_retry_after,
    _retry_delay_seconds,
    build_llm_client,
)
from aegis.enrich.triage import TriageOutcome, triage_finding

pytestmark = pytest.mark.unit


def test_semgrep_runner_missing_binary(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda _: None)
    runner = SemgrepRunner()
    with pytest.raises(ScannerError, match="Semgrep bulunamadı"):
        runner.get_version()


def test_semgrep_runner_version_and_scan(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/semgrep")
    calls: list[dict[str, Any]] = []

    def _fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append({"args": args, "shell": kwargs.get("shell")})
        if "--version" in args:
            return subprocess.CompletedProcess(args, 0, stdout="1.65.0\n", stderr="")
        return subprocess.CompletedProcess(
            args, 0, stdout=json.dumps({"results": [], "errors": []}), stderr=""
        )

    monkeypatch.setattr("subprocess.run", _fake_run)
    runner = SemgrepRunner()
    assert runner.get_version() == "1.65.0"
    target = tmp_path / "a.py"
    target.write_text("x = 1\n", encoding="utf-8")
    out = runner.scan([target])
    assert out == {"results": [], "errors": []}
    assert all(c["shell"] is False for c in calls)


def test_semgrep_runner_timeout_and_bad_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/semgrep")
    target = tmp_path / "a.py"
    target.write_text("x = 1\n", encoding="utf-8")
    runner = SemgrepRunner()

    def _timeout(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        raise subprocess.TimeoutExpired(cmd="semgrep", timeout=5)

    monkeypatch.setattr("subprocess.run", _timeout)
    with pytest.raises(ScannerError, match="zaman aşımına"):
        runner.scan([target], timeout_sec=5)

    def _bad_json(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 0, stdout="not-json", stderr="")

    monkeypatch.setattr("subprocess.run", _bad_json)
    with pytest.raises(ScannerError, match="geçerli JSON değil"):
        runner.scan([target])


def test_build_llm_client_validation() -> None:
    with pytest.raises(EnrichmentError, match="AEGIS_LLM_API_KEY"):
        build_llm_client("openai", "gpt-4o-mini", api_key=None)
    with pytest.raises(EnrichmentError, match="AEGIS_LLM_API_KEY"):
        build_llm_client("anthropic", "claude-3-5-sonnet", api_key=None)
    with pytest.raises(EnrichmentError, match="Desteklenmeyen"):
        build_llm_client("unknown", "model", api_key="k")

    ollama = build_llm_client("ollama", "llama3.1")
    assert isinstance(ollama, OpenAICompatibleClient)


def test_openai_and_anthropic_clients_with_mock_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempts = {"count": 0}

    def _openai_handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] == 1:
            return httpx.Response(429, json={"error": "rate limit"})
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"verdict":"true_positive"}'}}],
                "usage": {"total_tokens": 120},
            },
        )

    def _anthropic_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "content": [{"type": "text", "text": '{"verdict":"false_positive"}'}],
                "usage": {"input_tokens": 80, "output_tokens": 40},
            },
        )

    orig_async_client = httpx.AsyncClient

    def _make_openai_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        return orig_async_client(transport=httpx.MockTransport(_openai_handler))

    monkeypatch.setattr("aegis.enrich.llm.httpx.AsyncClient", _make_openai_client)
    oa = OpenAICompatibleClient("gpt-4o-mini", api_key="sk-test")
    res_oa = asyncio.run(oa.complete_json("sys", "usr", {}))
    assert res_oa.tokens_used == 120
    assert attempts["count"] == 2

    def _make_anthropic_client(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        return orig_async_client(transport=httpx.MockTransport(_anthropic_handler))

    monkeypatch.setattr("aegis.enrich.llm.httpx.AsyncClient", _make_anthropic_client)
    ant = AnthropicClient("claude-3-5-sonnet", api_key="sk-ant-test")
    res_ant = asyncio.run(ant.complete_json("sys", "usr", {}))
    assert res_ant.tokens_used == 120
    assert "false_positive" in res_ant.raw_text


def test_retry_delay_honors_retry_after_and_backoff() -> None:
    assert _parse_retry_after(None) is None
    assert _parse_retry_after("invalid") is None
    assert _parse_retry_after("-5") is None
    assert _parse_retry_after("12.5") == 12.5
    assert _parse_retry_after("999") == 30.0

    req = httpx.Request("POST", "https://example.com")
    resp_429_header = httpx.Response(429, headers={"Retry-After": "7"}, request=req)
    exc_429_header = httpx.HTTPStatusError("429", request=req, response=resp_429_header)
    assert _retry_delay_seconds(0, exc_429_header) == 7.0

    resp_429_plain = httpx.Response(429, request=req)
    exc_429_plain = httpx.HTTPStatusError("429", request=req, response=resp_429_plain)
    assert _retry_delay_seconds(0, exc_429_plain) == 2.0
    assert _retry_delay_seconds(1, exc_429_plain) == 4.0

    assert _retry_delay_seconds(0, httpx.ReadTimeout("timeout", request=req)) == 1.0
    assert _retry_delay_seconds(1, httpx.ReadTimeout("timeout", request=req)) == 2.0


def test_estimate_cost_usd_varies_by_model() -> None:
    from aegis.enrich.llm import _estimate_cost_usd

    assert _estimate_cost_usd("gpt-4o-mini", 1_000_000) == 0.30
    assert _estimate_cost_usd("claude-3-5-sonnet-latest", 1_000_000) == 6.00
    # Gemini without an input/output split: upper bound = output rate for all tokens.
    assert _estimate_cost_usd("gemini-2.5-flash-lite", 1_000_000) == 0.40
    assert _estimate_cost_usd("gemini-3.5-flash-lite", 1_000_000) == 2.50
    assert _estimate_cost_usd("gemini-3.8-flash", 1_000_000) == 7.50
    assert _estimate_cost_usd("gemini-pro-latest", 1_000_000) == 12.00
    assert _estimate_cost_usd("models/gemini-3.1-pro-preview", 1_000_000) == 12.00
    assert _estimate_cost_usd("claude-opus-4-20250514", 1_000_000) == 30.00
    assert _estimate_cost_usd("custom-unknown-model", 1_000_000) == 1.00


@pytest.mark.parametrize(
    "model",
    [
        "llama3.1:8b",
        "llama-3.3-70b-versatile",
        "mistral-large-latest",
        "qwen-max",
        "deepseek-r1:7b",
    ],
)
def test_a_model_name_that_looks_local_is_not_assumed_to_be_free(model: str) -> None:
    # Groq, the Mistral API and DashScope serve these names and charge for them: only the Ollama
    # client is free, so an unknown name gets the default rate (the safe side for the budget).
    from aegis.enrich.llm import _estimate_cost_usd

    assert _estimate_cost_usd(model, 1_000_000) == 1.00


def test_gemini_cost_uses_input_output_split() -> None:
    from aegis.enrich.llm import _estimate_cost_usd

    # Flash: $1.50 in / $7.50 out per 1M.
    split = _estimate_cost_usd(
        "gemini-3.8-flash", 1_000_000, input_tokens=800_000, output_tokens=200_000
    )
    assert split == 2.70
    # Output-heavy response costs more than a 70/30 blend would have estimated (3.30).
    heavy = _estimate_cost_usd(
        "gemini-3.8-flash", 1_000_000, input_tokens=100_000, output_tokens=900_000
    )
    assert heavy == 6.90
    # Thinking tokens counted only in the total are billed as output.
    thinking = _estimate_cost_usd(
        "gemini-3.8-flash", 1_000_000, input_tokens=500_000, output_tokens=100_000
    )
    assert thinking == 4.50


@pytest.mark.parametrize("client_class", [OpenAICompatibleClient, AnthropicClient])
@pytest.mark.parametrize(
    ("model", "expected"),
    [
        # `base_url` can point either client at a proxy or gateway serving any vendor's models, so
        # the price follows the model name for both API shapes (a low guess would delay the budget).
        ("claude-3-5-sonnet", 6.00),
        ("claude-opus-4-20250514", 30.00),
        ("gpt-4o-mini", 0.30),
        ("gpt-4o", 5.00),
        ("gemini-3.8-flash", 7.50),
        ("models/gemini-3.1-pro-preview", 12.00),
        ("custom-unknown-model", 1.00),
    ],
)
def test_a_paid_client_prices_the_model_name_whatever_its_api_shape(
    client_class: type[OpenAICompatibleClient | AnthropicClient], model: str, expected: float
) -> None:
    assert client_class(model, api_key="k")._cost_usd(1_000_000) == expected


@pytest.mark.parametrize(
    "model", ["gpt-4o", "claude-opus-4-20250514", "gemini-3.1-pro-preview", "my-own-finetune"]
)
def test_the_ollama_client_never_costs_anything(model: str) -> None:
    assert OllamaClient(model)._cost_usd(1_000_000, input_tokens=1, output_tokens=999_999) == 0.0


def test_the_anthropic_client_prices_a_gemini_model_behind_a_gateway_at_the_gemini_rate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "content": [{"type": "text", "text": "{}"}],
                "usage": {"input_tokens": 100_000, "output_tokens": 900_000},
            },
        )

    _mock_httpx(monkeypatch, _handler)
    client = AnthropicClient("gemini-3.8-flash", api_key="k", base_url="https://gateway.test/v1")
    res = asyncio.run(client.complete_json("sys", "usr", {}))

    # No input/output split is passed here: every token is priced at the Flash output rate.
    assert res.tokens_used == 1_000_000
    assert res.cost_usd == 7.50


def test_an_openai_compatible_client_charges_for_a_local_looking_name_on_a_paid_api(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "{}"}}],
                "usage": {"prompt_tokens": 100_000, "completion_tokens": 900_000},
            },
        )

    _mock_httpx(monkeypatch, _handler)
    client = build_llm_client(
        "openai", "mistral-large-latest", api_key="k", base_url="https://api.mistral.ai/v1"
    )
    res = asyncio.run(client.complete_json("sys", "usr", {}))

    assert res.cost_usd == 1.00  # it used to be 0.0, and a USD budget could never fill up


def test_ollama_is_always_free_whatever_the_model_is_called(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "{}"}}],
                "usage": {"prompt_tokens": 100_000, "completion_tokens": 900_000},
            },
        )

    _mock_httpx(monkeypatch, _handler)
    for model in ("gpt-4o", "claude-opus-4-20250514", "gemini-3.8-flash", "my-own-finetune"):
        client = build_llm_client("ollama", model)
        res = asyncio.run(client.complete_json("sys", "usr", {}))
        assert res.tokens_used == 1_000_000
        assert res.cost_usd == 0.0, model


def test_build_llm_client_returns_the_client_that_matches_the_provider() -> None:
    assert type(build_llm_client("openai", "gpt-4o-mini", api_key="k")) is OpenAICompatibleClient
    assert type(build_llm_client("OpenAI", "gemini-3.8-flash", api_key="k")) is (
        OpenAICompatibleClient
    )
    assert type(build_llm_client("anthropic", "claude-3-5-sonnet", api_key="k")) is AnthropicClient
    assert type(build_llm_client("ollama", "llama3.1")) is OllamaClient


def test_openai_compatible_client_passes_token_split_to_cost(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "{}"}}],
                "usage": {"prompt_tokens": 100_000, "completion_tokens": 900_000},
            },
        )

    _mock_httpx(monkeypatch, _handler)
    client = OpenAICompatibleClient("gemini-3.8-flash", api_key="k")
    res = asyncio.run(client.complete_json("sys", "usr", {}))
    assert res.tokens_used == 1_000_000
    assert res.cost_usd == 6.90


@pytest.mark.parametrize(
    "bad_payload",
    [
        {"choices": ["not-a-dict"]},
        {"choices": [{"message": "not-a-dict"}]},
        {"choices": [{"message": {"content": "{}"}}], "usage": {"total_tokens": "NaN"}},
    ],
)
def test_openai_client_raises_enrichment_error_on_malformed_response(
    monkeypatch: pytest.MonkeyPatch, bad_payload: dict[str, Any]
) -> None:
    import json

    from aegis.domain.errors import EnrichmentError

    orig_async_client = httpx.AsyncClient

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text=json.dumps(bad_payload))

    monkeypatch.setattr(
        "aegis.enrich.llm.httpx.AsyncClient",
        lambda *a, **kw: orig_async_client(transport=httpx.MockTransport(_handler)),
    )
    client = OpenAICompatibleClient("gpt-4o-mini", api_key="sk-test")
    with pytest.raises(EnrichmentError):
        asyncio.run(client.complete_json("sys", "usr", {}))


_NON_FINITE_OR_NEGATIVE_USAGE = [
    '"total_tokens": Infinity',  # Python's json.loads accepts these literals
    '"total_tokens": -Infinity',
    '"total_tokens": NaN',
    '"total_tokens": 1e999',  # parses to inf
    '"total_tokens": -5',
    '"prompt_tokens": 1e999, "completion_tokens": 3',
    '"prompt_tokens": 3, "completion_tokens": -1',
    '"total_tokens": 1' + "0" * 400,  # huge int: the cost estimate would overflow a float
]


@pytest.mark.parametrize("usage_json", _NON_FINITE_OR_NEGATIVE_USAGE)
def test_openai_client_rejects_non_finite_negative_or_absurd_usage(
    monkeypatch: pytest.MonkeyPatch, usage_json: str
) -> None:
    # `int(float("inf"))` raises OverflowError, which only EnrichmentError handlers catch: it
    # crashed the whole scan and left the budget reservation held.
    body = '{"choices": [{"message": {"content": "{}"}}], "usage": {' + usage_json + "}}"
    _mock_httpx(monkeypatch, lambda request: httpx.Response(200, text=body))
    client = OpenAICompatibleClient("gpt-4o-mini", api_key="sk-test")
    with pytest.raises(EnrichmentError, match="geçersiz"):
        asyncio.run(client.complete_json("sys", "usr", {}))


@pytest.mark.parametrize(
    "usage_json",
    [
        '"input_tokens": Infinity, "output_tokens": 1',
        '"input_tokens": 1, "output_tokens": 1e999',
        '"input_tokens": -1, "output_tokens": 1',
        '"input_tokens": 1, "output_tokens": "many"',
    ],
)
def test_anthropic_client_rejects_non_finite_negative_or_bad_usage(
    monkeypatch: pytest.MonkeyPatch, usage_json: str
) -> None:
    body = '{"content": [{"type": "text", "text": "{}"}], "usage": {' + usage_json + "}}"
    _mock_httpx(monkeypatch, lambda request: httpx.Response(200, text=body))
    client = AnthropicClient("claude-3-5-sonnet", api_key="sk-ant-test")
    with pytest.raises(EnrichmentError, match="geçersiz"):
        asyncio.run(client.complete_json("sys", "usr", {}))


def test_usage_counts_still_accept_plain_numbers() -> None:
    from aegis.enrich.llm import _optional_int

    assert _optional_int({}, "total_tokens") is None
    assert _optional_int({"total_tokens": None}, "total_tokens") is None
    assert _optional_int({"total_tokens": 0}, "total_tokens") == 0
    assert _optional_int({"total_tokens": "12"}, "total_tokens") == 12
    assert _optional_int({"total_tokens": 12.9}, "total_tokens") == 12


def test_unparsable_usage_marks_the_finding_unverified_and_frees_the_reservation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    body = '{"choices": [{"message": {"content": "{}"}}], "usage": {"total_tokens": Infinity}}'
    _mock_httpx(monkeypatch, lambda request: httpx.Response(200, text=body))
    client = OpenAICompatibleClient("gpt-4o-mini", api_key="sk-test")
    budget = BudgetGuard(max_usd=0, max_tokens=100_000)
    outcome = asyncio.run(
        triage_finding(_triage_finding_fixture(), "q = x", client=client, budget=budget)
    )
    assert outcome.verdict.status is TriageStatus.UNVERIFIED
    assert "geçersiz" in outcome.verdict.rationale
    assert budget.reserved_tokens == 0
    assert budget.exceeded is False


class _RaisingLLM:
    model_id = "fake-model"

    def __init__(self, exc: BaseException) -> None:
        self._exc = exc

    async def complete_json(
        self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 4096
    ) -> Any:
        raise self._exc


@pytest.mark.parametrize("exc", [OverflowError("boom"), RuntimeError("boom"), KeyError("boom")])
def test_reservation_is_released_when_the_client_raises_anything(exc: Exception) -> None:
    async def _run() -> BudgetGuard:
        budget = BudgetGuard(max_usd=0, max_tokens=100_000)
        with pytest.raises(type(exc)):
            await triage_finding(
                _triage_finding_fixture(), "q = x", client=_RaisingLLM(exc), budget=budget
            )
        return budget

    budget = asyncio.run(_run())
    assert budget.reserved_tokens == 0
    assert budget.exceeded is False


def test_reservation_is_released_when_the_call_is_cancelled() -> None:
    class _HangingLLM:
        model_id = "fake-model"

        async def complete_json(
            self, system: str, user: str, schema: dict[str, Any], max_tokens: int = 4096
        ) -> Any:
            await asyncio.sleep(3600)

    async def _run() -> BudgetGuard:
        budget = BudgetGuard(max_usd=0, max_tokens=100_000)
        with pytest.raises(TimeoutError):
            await asyncio.wait_for(
                triage_finding(
                    _triage_finding_fixture(), "q = x", client=_HangingLLM(), budget=budget
                ),
                timeout=0.05,
            )
        return budget

    assert asyncio.run(_run()).reserved_tokens == 0


def test_request_pacer_enforces_minimum_interval() -> None:
    import time

    pacer = RequestPacer(0.05)

    async def _run() -> float:
        t0 = time.monotonic()
        await asyncio.gather(pacer.wait_turn(), pacer.wait_turn(), pacer.wait_turn())
        return time.monotonic() - t0

    elapsed = asyncio.run(_run())
    assert elapsed >= 0.08


def test_paced_client_reusable_across_event_loops(monkeypatch: pytest.MonkeyPatch) -> None:
    import threading

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "{}"}}], "usage": {"total_tokens": 1}},
        )

    _mock_httpx(monkeypatch, _handler)
    client = OpenAICompatibleClient("gpt-4o-mini", api_key="sk-test", pacer=RequestPacer(0.01))

    async def _contend() -> None:
        await asyncio.gather(*(client.complete_json("sys", "usr", {}) for _ in range(3)))

    # Successive asyncio.run calls (as run_scan / run_triage do) with contention each time.
    asyncio.run(_contend())
    asyncio.run(_contend())

    # Concurrent asyncio.run calls from two threads sharing the same paced client.
    errors: list[BaseException] = []

    def _worker() -> None:
        try:
            asyncio.run(_contend())
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [threading.Thread(target=_worker) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []


def test_pacer_spacing_holds_for_actual_dispatch_order_across_loops() -> None:
    """A waiter delayed past a later waiter's turn must not dispatch right after it."""
    import threading
    import time

    interval = 0.05
    pacer = RequestPacer(interval)
    admitted: list[float] = []
    admitted_lock = threading.Lock()

    async def _caller(stall: float) -> None:
        await pacer.wait_turn()
        with admitted_lock:
            admitted.append(time.monotonic())
        # Stall this loop so other loops' waiters are scheduled late / out of order.
        time.sleep(stall)

    def _worker(stalls: list[float]) -> None:
        async def _run() -> None:
            await asyncio.gather(*(_caller(s) for s in stalls))

        asyncio.run(_run())

    threads = [
        threading.Thread(target=_worker, args=([0.07, 0.0, 0.0],)),
        threading.Thread(target=_worker, args=([0.0, 0.07, 0.0],)),
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    admitted.sort()
    assert len(admitted) == 6
    gaps = [b - a for a, b in zip(admitted, admitted[1:], strict=False)]
    assert min(gaps) >= interval * 0.95


def test_cancelled_waiters_do_not_delay_reused_pacer() -> None:
    import time

    interval = 0.05
    pacer = RequestPacer(interval)

    async def _queue_and_cancel() -> None:
        await pacer.wait_turn()  # first request dispatches immediately
        waiters = [asyncio.create_task(pacer.wait_turn()) for _ in range(10)]
        await asyncio.sleep(0.01)
        for w in waiters:
            w.cancel()
        await asyncio.gather(*waiters, return_exceptions=True)

    asyncio.run(_queue_and_cancel())

    async def _next() -> float:
        t0 = time.monotonic()
        await pacer.wait_turn()
        return time.monotonic() - t0

    # Without leftover reservations the next request waits at most one interval,
    # not 10 cancelled slots (~0.5s).
    assert asyncio.run(_next()) < interval * 2


class _CountingPacer(RequestPacer):
    def __init__(self) -> None:
        super().__init__(0.0)
        self.calls = 0

    async def wait_turn(self) -> None:
        self.calls += 1


def _mock_httpx(monkeypatch: pytest.MonkeyPatch, handler: Any) -> None:
    orig_async_client = httpx.AsyncClient

    def _make(*args: Any, **kwargs: Any) -> httpx.AsyncClient:
        return orig_async_client(transport=httpx.MockTransport(handler))

    monkeypatch.setattr("aegis.enrich.llm.httpx.AsyncClient", _make)


def _no_sleep(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _instant(_seconds: float) -> None:
        return None

    monkeypatch.setattr("aegis.enrich.llm.asyncio.sleep", _instant)


def test_pacer_gates_every_http_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    attempts = {"count": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] < 3:
            return httpx.Response(429, json={"error": "rate"})
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "{}"}}], "usage": {"total_tokens": 1}},
        )

    _mock_httpx(monkeypatch, _handler)
    _no_sleep(monkeypatch)
    pacer = _CountingPacer()
    client = OpenAICompatibleClient("gpt-4o-mini", api_key="sk-test", pacer=pacer)
    asyncio.run(client.complete_json("sys", "usr", {}))
    assert attempts["count"] == 3
    assert pacer.calls == 3


def _triage_finding_fixture() -> Finding:
    return Finding(
        fingerprint="sha256:p",
        rule_id="py.sqli",
        title="SQLi",
        severity=Severity.MEDIUM,
        language="python",
        location=Location(file="app/db.py", start_line=1, end_line=1),
        message="msg",
        metadata=FindingMetadata(semgrep_version="1.60.0", scanned_at="t", repo_id="r"),
    )


def test_pacer_gates_schema_retry_after_malformed_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    valid = json.dumps(
        {
            "verdict": "true_positive",
            "confidence": 0.9,
            "severity_adjustment": "keep",
            "rationale": "r",
            "remediation": "m",
        }
    )
    replies = iter(["not json", valid])

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": next(replies)}}],
                "usage": {"total_tokens": 10},
            },
        )

    _mock_httpx(monkeypatch, _handler)
    pacer = _CountingPacer()
    client = OpenAICompatibleClient("gpt-4o-mini", api_key="sk-test", pacer=pacer)
    outcome = asyncio.run(
        triage_finding(_triage_finding_fixture(), "q = x", client=client, budget=BudgetGuard())
    )
    assert outcome.schema_ok is True
    assert pacer.calls == 2


def test_budget_exhausted_findings_skip_pacer() -> None:
    import time

    pacer = _CountingPacer()
    client = OpenAICompatibleClient("gpt-4o-mini", api_key="sk-test", pacer=pacer)
    budget = BudgetGuard(max_usd=1.0, max_tokens=1)

    async def _run() -> list[TriageOutcome]:
        return await asyncio.gather(
            *(
                triage_finding(_triage_finding_fixture(), "q", client=client, budget=budget)
                for _ in range(20)
            )
        )

    t0 = time.monotonic()
    outcomes = asyncio.run(_run())
    assert time.monotonic() - t0 < 1.0
    assert pacer.calls == 0
    assert all(o.verdict.status is TriageStatus.UNVERIFIED for o in outcomes)


def test_schema_retry_refused_by_the_budget_is_reported_as_budget(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # The first reply is malformed, but the retry is not made because the budget is spent. The
    # report used to say "LLM output did not match the JSON schema", hiding the real cause.
    requests = {"count": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        requests["count"] += 1
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "not json"}}],
                "usage": {"total_tokens": 10_000},
            },
        )

    _mock_httpx(monkeypatch, _handler)
    client = OpenAICompatibleClient("gpt-4o-mini", api_key="sk-test")
    budget = BudgetGuard(max_usd=0, max_tokens=10_050)
    outcome = asyncio.run(
        triage_finding(_triage_finding_fixture(), "q = x", client=client, budget=budget)
    )
    assert outcome.verdict.status is TriageStatus.UNVERIFIED
    assert outcome.verdict.rationale == "Bütçe sınırı aşıldı."
    assert outcome.tokens_used == 10_000
    assert requests["count"] == 1
    assert budget.reserved_tokens == 0


def test_malformed_replies_twice_are_reported_as_schema_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": "not json"}}], "usage": {"total_tokens": 10}},
        )

    _mock_httpx(monkeypatch, _handler)
    client = OpenAICompatibleClient("gpt-4o-mini", api_key="sk-test")
    budget = BudgetGuard(max_usd=0, max_tokens=0)
    outcome = asyncio.run(
        triage_finding(_triage_finding_fixture(), "q = x", client=client, budget=budget)
    )
    assert outcome.verdict.status is TriageStatus.UNVERIFIED
    assert "şema" in outcome.verdict.rationale
    assert outcome.tokens_used == 20
    assert budget.reserved_tokens == 0


def test_build_llm_client_wires_request_delay() -> None:
    paced = build_llm_client("ollama", "llama3.1", request_delay_sec=0.5)
    assert isinstance(paced, OpenAICompatibleClient)
    assert isinstance(paced._pacer, RequestPacer)
    unpaced = build_llm_client("ollama", "llama3.1")
    assert isinstance(unpaced, OpenAICompatibleClient)
    assert unpaced._pacer is None


def _config_args(args: list[str]) -> list[str]:
    return [args[i + 1] for i, a in enumerate(args) if a == "--config"]


def test_semgrep_auto_scan_also_runs_bundled_aegis_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Field test 2026-11-18: a target repo without `rules/` ran only `--config auto`, so Aegis's
    # own rules (e.g. request-controlled getattr) never ran.
    from aegis.detection.semgrep import bundled_rules_dir

    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/semgrep")
    calls: list[list[str]] = []

    def _fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        return subprocess.CompletedProcess(
            args, 0, stdout=json.dumps({"results": [], "errors": []}), stderr=""
        )

    monkeypatch.setattr("subprocess.run", _fake_run)
    target = tmp_path / "a.py"
    target.write_text("x = 1\n", encoding="utf-8")

    bundled = bundled_rules_dir()
    assert bundled is not None and (bundled / "python-security.yml").is_file()

    SemgrepRunner(allow_network=True).scan([target])
    assert _config_args(calls[-1]) == ["auto", str(bundled)]

    # A repository's own rules directory replaces both (unchanged behaviour).
    own = tmp_path / "rules"
    own.mkdir()
    (own / "own.yml").write_text("rules: []\n", encoding="utf-8")
    SemgrepRunner(allow_network=True).scan([target], rules_dir=own)
    assert _config_args(calls[-1]) == [str(own)]


def test_semgrep_local_rule_ids_drop_cwd_dependent_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Semgrep prefixes local rule ids with the config path relative to its cwd, e.g.
    # `home.user.aegis.rules.aegis.python.x` — leaking the home path into reports and changing
    # fingerprints from machine to machine. Registry ids must stay untouched.
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yml").write_text(
        "rules:\n  - id: aegis.python.x\n    pattern: eval(...)\n", encoding="utf-8"
    )
    leaked = "home.user.project.rules.aegis.python.x"
    registry = "python.lang.security.audit.y"

    def _fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        body = {"results": [{"check_id": leaked}, {"check_id": registry}], "errors": []}
        return subprocess.CompletedProcess(args, 0, stdout=json.dumps(body), stderr="")

    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/semgrep")
    monkeypatch.setattr("subprocess.run", _fake_run)
    target = tmp_path / "a.py"
    target.write_text("x = 1\n", encoding="utf-8")

    out = SemgrepRunner(allow_network=True).scan([target], rules_dir=rules)
    assert [r["check_id"] for r in out["results"]] == ["aegis.python.x", registry]


def test_local_rule_ids_with_trailing_comments_are_recognized(tmp_path: Path) -> None:
    # Qodo PR #6: `- id: custom.rule # note` was not recognized, so its prefix stayed.
    from aegis.detection.semgrep import _local_rule_ids

    (tmp_path / "r.yaml").write_text(
        "rules:\n"
        "  - id: custom.rule # note\n"
        '  - id: "quoted.rule"  # another\n'
        "  - id: 'single.rule'\n"
        "    message: m\n",
        encoding="utf-8",
    )
    assert _local_rule_ids(tmp_path) == {"custom.rule", "quoted.rule", "single.rule"}


def test_semgrep_runs_in_scan_root_with_relative_targets(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Semgrep resolves `paths:` include/exclude patterns against relative target paths; with
    # absolute targets, directory patterns such as `settings/*.py` or `tests/` never matched.
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/semgrep")
    seen: list[dict[str, Any]] = []

    def _fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        seen.append({"args": args, "cwd": kwargs.get("cwd")})
        return subprocess.CompletedProcess(
            args, 0, stdout=json.dumps({"results": [], "errors": []}), stderr=""
        )

    monkeypatch.setattr("subprocess.run", _fake_run)
    pkg = tmp_path / "proj" / "settings"
    pkg.mkdir(parents=True)
    target = pkg / "prod.py"
    target.write_text("DEBUG = True\n", encoding="utf-8")
    rules = tmp_path / "proj" / "rules"
    rules.mkdir()
    (rules / "own.yml").write_text("rules: []\n", encoding="utf-8")

    SemgrepRunner(allow_network=False).scan([target], rules_dir=rules, root=tmp_path / "proj")
    assert seen[-1]["cwd"] == str(tmp_path / "proj")
    assert seen[-1]["args"][-1] == "settings/prod.py"


def test_server_errors_use_429_backoff_and_retry_after_on_503() -> None:
    # PyGoat online run 2026-11-18: 10 of 102 findings ended unverified with HTTP 503 because 5xx
    # retried after only 1/2/4 s and ignored Retry-After.
    req = httpx.Request("POST", "https://example.com")
    for status in (500, 502, 503, 504):
        exc = httpx.HTTPStatusError(
            str(status), request=req, response=httpx.Response(status, request=req)
        )
        assert [_retry_delay_seconds(a, exc) for a in range(3)] == [2.0, 4.0, 8.0], status
    resp_503 = httpx.Response(503, headers={"Retry-After": "9"}, request=req)
    exc_503 = httpx.HTTPStatusError("503", request=req, response=resp_503)
    assert _retry_delay_seconds(0, exc_503) == 9.0
    resp_500 = httpx.Response(500, headers={"Retry-After": "9"}, request=req)
    exc_500 = httpx.HTTPStatusError("500", request=req, response=resp_500)
    assert _retry_delay_seconds(0, exc_500) == 2.0  # Retry-After only for 429 / 503


def test_post_with_retries_waits_as_told_on_503(monkeypatch: pytest.MonkeyPatch) -> None:
    from aegis.enrich.llm import _post_with_retries

    responses = [
        httpx.Response(503, headers={"Retry-After": "5"}, json={}),
        httpx.Response(503, json={}),
        httpx.Response(200, json={"ok": True}),
    ]

    def _handler(request: httpx.Request) -> httpx.Response:
        return responses.pop(0)

    orig_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        "aegis.enrich.llm.httpx.AsyncClient",
        lambda *a, **k: orig_async_client(transport=httpx.MockTransport(_handler)),
    )
    slept: list[float] = []

    async def _fake_sleep(delay: float) -> None:
        slept.append(delay)

    monkeypatch.setattr("aegis.enrich.llm.asyncio.sleep", _fake_sleep)
    data = asyncio.run(_post_with_retries("https://example.com", headers={}, payload={}))
    assert data == {"ok": True}
    assert slept == [5.0, 4.0]


@pytest.mark.parametrize("status", [400, 401, 403, 404, 422])
def test_client_errors_fail_fast_without_retry_and_without_leaking_secrets(
    monkeypatch: pytest.MonkeyPatch, status: int
) -> None:
    # A wrong key (401/403), model (404) or payload (400) never heals: retrying cost four requests
    # and 1 + 2 + 4 s of backoff per finding. The final message must not echo the URL (a key may be
    # a query parameter), the headers or the response body.
    from aegis.enrich.llm import _post_with_retries

    requests: list[httpx.Request] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(status, json={"error": "bad key sk-body-secret"})

    _mock_httpx(monkeypatch, _handler)
    slept: list[float] = []

    async def _record_sleep(delay: float) -> None:
        slept.append(delay)

    monkeypatch.setattr("aegis.enrich.llm.asyncio.sleep", _record_sleep)
    with pytest.raises(EnrichmentError) as caught:
        asyncio.run(
            _post_with_retries(
                "https://example.com/v1/chat?key=SECRET-QUERY-KEY",
                headers={"Authorization": "Bearer SECRET-HEADER-TOKEN"},
                payload={},
            )
        )
    assert len(requests) == 1
    assert slept == []
    message = str(caught.value)
    assert str(status) in message
    for secret in ("SECRET-QUERY-KEY", "SECRET-HEADER-TOKEN", "sk-body-secret", "example.com"):
        assert secret not in message


@pytest.mark.parametrize("status", [429, 500, 502, 503, 504, 529])  # 529: Anthropic "overloaded"
def test_retryable_statuses_are_still_retried(monkeypatch: pytest.MonkeyPatch, status: int) -> None:
    from aegis.enrich.llm import _post_with_retries

    responses = [
        httpx.Response(status, json={}),
        httpx.Response(status, json={}),
        httpx.Response(200, json={"ok": True}),
    ]
    _mock_httpx(monkeypatch, lambda request: responses.pop(0))
    _no_sleep(monkeypatch)
    data = asyncio.run(_post_with_retries("https://example.com", headers={}, payload={}))
    assert data == {"ok": True}
    assert responses == []


def test_transport_errors_are_still_retried(monkeypatch: pytest.MonkeyPatch) -> None:
    from aegis.enrich.llm import _post_with_retries

    attempts = {"count": 0}

    def _handler(request: httpx.Request) -> httpx.Response:
        attempts["count"] += 1
        if attempts["count"] < 3:
            raise httpx.ConnectError("connection refused", request=request)
        return httpx.Response(200, json={"ok": True})

    _mock_httpx(monkeypatch, _handler)
    _no_sleep(monkeypatch)
    data = asyncio.run(_post_with_retries("https://example.com", headers={}, payload={}))
    assert data == {"ok": True}
    assert attempts["count"] == 3


def test_retry_after_accepts_http_dates() -> None:
    # Qodo PR #10: RFC 9110 allows `Retry-After: <HTTP-date>`; only delay-seconds was parsed.
    from datetime import UTC, datetime, timedelta
    from email.utils import format_datetime

    far_future = format_datetime(datetime.now(UTC) + timedelta(hours=1), usegmt=True)
    assert _parse_retry_after(far_future) == 30.0  # capped like numeric values
    soon = format_datetime(datetime.now(UTC) + timedelta(seconds=20), usegmt=True)
    delay = _parse_retry_after(soon)
    assert delay is not None and 15.0 <= delay <= 20.0
    past = format_datetime(datetime.now(UTC) - timedelta(minutes=5), usegmt=True)
    assert _parse_retry_after(past) is None  # expired: fall back to backoff
    assert _parse_retry_after("Thu, 99 Foo 2026 25:61:00 GMT") is None

    req = httpx.Request("POST", "https://example.com")
    resp = httpx.Response(503, headers={"Retry-After": far_future}, request=req)
    exc = httpx.HTTPStatusError("503", request=req, response=resp)
    assert _retry_delay_seconds(0, exc) == 30.0


@pytest.mark.parametrize("value", ["nan", "NaN", " -nan ", "-inf"])
def test_retry_after_rejects_non_finite_values(value: str) -> None:
    # Verifier review of PR #10: float("nan") parses, `nan <= 0` is False and min(nan, 30) is nan,
    # so `Retry-After: nan` reached asyncio.sleep(nan) -> ValueError.
    assert _parse_retry_after(value) is None


def test_malformed_retry_after_cannot_abort_the_scan(monkeypatch: pytest.MonkeyPatch) -> None:
    import math

    from aegis.enrich.llm import _post_with_retries

    def _handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, headers={"Retry-After": "nan"}, json={})

    orig_async_client = httpx.AsyncClient
    monkeypatch.setattr(
        "aegis.enrich.llm.httpx.AsyncClient",
        lambda *a, **k: orig_async_client(transport=httpx.MockTransport(_handler)),
    )
    slept: list[float] = []

    async def _strict_sleep(delay: float) -> None:
        if not math.isfinite(delay):  # what asyncio.sleep does with NaN
            raise ValueError("Invalid delay: NaN")
        slept.append(delay)

    monkeypatch.setattr("aegis.enrich.llm.asyncio.sleep", _strict_sleep)
    with pytest.raises(EnrichmentError):  # -> finding becomes unverified, other findings go on
        asyncio.run(_post_with_retries("https://example.com", headers={}, payload={}))
    assert slept == [2.0, 4.0, 8.0]  # fell back to the 5xx backoff


def test_retry_after_date_overflow_falls_back(monkeypatch: pytest.MonkeyPatch) -> None:
    # Qodo PR #10: an enormous numeric zone offset makes parsedate_to_datetime raise OverflowError
    # on Python 3.12 (ValueError on 3.13+), which escaped and stopped the request.
    huge_offset = "Wed, 18 Nov 2026 16:20:00 +99999999999999999999"
    assert _parse_retry_after(huge_offset) is None  # real input, every supported Python

    def _overflow(value: str) -> Any:
        raise OverflowError("date value out of range")

    # Deterministic on every Python version: the parser itself raises OverflowError.
    monkeypatch.setattr("aegis.enrich.llm.parsedate_to_datetime", _overflow)
    assert _parse_retry_after("Wed, 18 Nov 2026 16:20:00 GMT") is None
    req = httpx.Request("POST", "https://example.com")
    resp = httpx.Response(503, headers={"Retry-After": huge_offset}, request=req)
    exc = httpx.HTTPStatusError("503", request=req, response=resp)
    assert _retry_delay_seconds(0, exc) == 2.0


def test_semgrep_runs_single_job_for_deterministic_results(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Semgrep's parallel mode silently dropped a finding on a large vendored file and made the
    # finding count flap between runs (DVPWA, 2026-11-19); `--jobs 1` was stable and complete.
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/semgrep")
    calls: list[list[str]] = []

    def _fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        return subprocess.CompletedProcess(
            args, 0, stdout=json.dumps({"results": [], "errors": []}), stderr=""
        )

    monkeypatch.setattr("subprocess.run", _fake_run)
    target = tmp_path / "a.py"
    target.write_text("x = 1\n", encoding="utf-8")
    SemgrepRunner(allow_network=True).scan([target])
    args = calls[-1]
    assert args[args.index("--jobs") + 1] == "1"
    assert args.index("--jobs") < args.index("--")  # an option, not a target


def _record_semgrep_calls(monkeypatch: pytest.MonkeyPatch) -> list[list[str]]:
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/semgrep")
    calls: list[list[str]] = []

    def _fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append(args)
        return subprocess.CompletedProcess(
            args, 0, stdout=json.dumps({"results": [], "errors": []}), stderr=""
        )

    monkeypatch.setattr("subprocess.run", _fake_run)
    return calls


def _scan_target(tmp_path: Path) -> Path:
    target = tmp_path / "a.py"
    target.write_text("x = 1\n", encoding="utf-8")
    return target


@pytest.mark.parametrize("files", [[], ["helper.py", "README.md", "config.json"]])
def test_rules_dir_without_rule_files_keeps_the_default_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, files: list[str]
) -> None:
    # An unrelated `rules/` code package in the scanned repository used to replace `auto` and the
    # bundled rules, so Semgrep exited 7 ("No config given") and the scan aborted.
    from aegis.detection.semgrep import bundled_rules_dir

    calls = _record_semgrep_calls(monkeypatch)
    rules = tmp_path / "rules"
    rules.mkdir()
    for name in files:
        (rules / name).write_text("x = 1\n", encoding="utf-8")

    out = SemgrepRunner(allow_network=True).scan(
        [_scan_target(tmp_path)], rules_dir=rules, root=tmp_path
    )

    assert _config_args(calls[-1]) == ["auto", str(bundled_rules_dir())]
    assert len(out["errors"]) == 1
    warning = out["errors"][0]
    assert warning["level"] == "warn"
    assert "'rules'" in warning["message"] and ".yml/.yaml" in warning["message"]


@pytest.mark.parametrize("rule_file", ["own.yml", "own.yaml", "python/own.yml"])
def test_rules_dir_with_rule_files_is_still_used_without_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, rule_file: str
) -> None:
    calls = _record_semgrep_calls(monkeypatch)
    rules = tmp_path / "rules"
    (rules / rule_file).parent.mkdir(parents=True)
    (rules / rule_file).write_text("rules: []\n", encoding="utf-8")

    out = SemgrepRunner(allow_network=True).scan([_scan_target(tmp_path)], rules_dir=rules)

    assert _config_args(calls[-1]) == [str(rules.resolve())]
    assert out["errors"] == []


def test_single_rule_file_is_still_a_valid_rules_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _record_semgrep_calls(monkeypatch)
    rule_file = tmp_path / "one.yml"
    rule_file.write_text("rules: []\n", encoding="utf-8")

    out = SemgrepRunner(allow_network=True).scan([_scan_target(tmp_path)], rules_dir=rule_file)

    assert _config_args(calls[-1]) == [str(rule_file.resolve())]
    assert out["errors"] == []


def test_offline_scan_with_rules_dir_without_rule_files_says_why(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _record_semgrep_calls(monkeypatch)
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "helper.py").write_text("x = 1\n", encoding="utf-8")

    with pytest.raises(ScannerError, match=r"Çevrimdışı.*'rules' içinde .yml/.yaml"):
        SemgrepRunner(allow_network=False).scan(
            [_scan_target(tmp_path)], rules_dir=rules, root=tmp_path
        )
    assert calls == []


def test_has_rule_files_and_bundled_rules_dir_share_one_definition(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from aegis.detection import semgrep as semgrep_module

    empty = tmp_path / "empty"
    empty.mkdir()
    (empty / "helper.py").write_text("x = 1\n", encoding="utf-8")
    nested = tmp_path / "nested"
    (nested / "deep").mkdir(parents=True)
    (nested / "deep" / "r.yaml").write_text("rules: []\n", encoding="utf-8")

    assert not semgrep_module.has_rule_files(empty)
    assert not semgrep_module.has_rule_files(tmp_path / "missing")
    assert not semgrep_module.has_rule_files(empty / "helper.py")
    assert semgrep_module.has_rule_files(nested)

    # A single file counts when it is a rule file (`aegis scan --rules one.yml`).
    (empty / "one.yml").write_text("rules: []\n", encoding="utf-8")
    assert semgrep_module.has_rule_files(empty / "one.yml")
    assert not semgrep_module.has_rule_files(empty / "helper.py")
    (empty / "one.yml").unlink()
    # ... but a directory that merely has a rule-file name is not one.
    (empty / "named.yaml").mkdir()
    assert not semgrep_module.has_rule_files(empty)

    # `bundled_rules_dir` goes through the same check (so `.yaml` counts, a code dir does not).
    monkeypatch.setattr(semgrep_module, "_PACKAGED_RULES_DIR", empty)
    monkeypatch.setattr(semgrep_module, "_CHECKOUT_RULES_DIR", nested)
    assert semgrep_module.bundled_rules_dir() == nested
    monkeypatch.setattr(semgrep_module, "_CHECKOUT_RULES_DIR", empty)
    assert semgrep_module.bundled_rules_dir() is None


@pytest.mark.parametrize("stdout", ["", "\n", "  \n\n"])
def test_semgrep_version_with_empty_output_is_a_scanner_error(
    monkeypatch: pytest.MonkeyPatch, stdout: str
) -> None:
    # `"".splitlines()[0]` raised IndexError, which nothing upstream catches.
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/semgrep")

    def _empty(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args, 0, stdout=stdout, stderr="")

    monkeypatch.setattr("subprocess.run", _empty)
    with pytest.raises(ScannerError, match="boş çıktı"):
        SemgrepRunner().get_version()


@pytest.mark.parametrize("output", [{"results": []}, {"results": [], "errors": None}])
def test_adapter_warning_creates_the_errors_list_when_semgrep_output_has_none(
    output: dict[str, Any],
) -> None:
    from aegis.detection.semgrep import _add_warnings

    _add_warnings(output, ["note"])

    assert output["errors"] == [{"level": "warn", "message": "note"}]


@pytest.mark.parametrize("allow_network", [True, False])
def test_semgrep_runner_sets_env_to_disable_version_check(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, allow_network: bool
) -> None:
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/semgrep")
    envs: list[tuple[list[str], dict[str, str] | None]] = []

    def _fake_run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        envs.append((args, kwargs.get("env")))
        if "--version" in args:
            return subprocess.CompletedProcess(args, 0, stdout="1.65.0\n", stderr="")
        return subprocess.CompletedProcess(
            args, 0, stdout=json.dumps({"results": [], "errors": []}), stderr=""
        )

    monkeypatch.setattr("subprocess.run", _fake_run)
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "r.yml").write_text("rules: []\n", encoding="utf-8")
    target = tmp_path / "a.py"
    target.write_text("x = 1\n", encoding="utf-8")

    runner = SemgrepRunner(allow_network=allow_network)
    runner.get_version()
    runner.validate_rules(rules)
    runner.scan([target], rules_dir=rules)

    assert len(envs) == 3
    for _args, env in envs:
        assert env is not None
        assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
        if not allow_network:
            assert env["SEMGREP_SEND_METRICS"] == "off"
