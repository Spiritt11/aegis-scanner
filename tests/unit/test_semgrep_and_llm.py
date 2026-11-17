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
from aegis.domain.errors import EnrichmentError, ScannerError
from aegis.enrich.llm import (
    AnthropicClient,
    OpenAICompatibleClient,
    _parse_retry_after,
    _retry_delay_seconds,
    build_llm_client,
)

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

    assert _estimate_cost_usd("llama3.1:8b", 1_000_000) == 0.0
    assert _estimate_cost_usd("gpt-4o-mini", 1_000_000) == 0.30
    assert _estimate_cost_usd("claude-3-5-sonnet-latest", 1_000_000) == 6.00
    assert _estimate_cost_usd("claude-opus-4-20250514", 1_000_000) == 30.00
    assert _estimate_cost_usd("custom-unknown-model", 1_000_000) == 1.00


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


def test_request_pacer_enforces_minimum_interval() -> None:
    import time

    from aegis.app.scan_pipeline import _RequestPacer

    pacer = _RequestPacer(0.05)

    async def _run() -> float:
        t0 = time.monotonic()
        await asyncio.gather(pacer.wait_turn(), pacer.wait_turn(), pacer.wait_turn())
        return time.monotonic() - t0

    elapsed = asyncio.run(_run())
    assert elapsed >= 0.08
