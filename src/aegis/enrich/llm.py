"""Provider-agnostic LLM client adapter with retries and timeout."""

from __future__ import annotations

import asyncio
import math
import threading
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any, Protocol

import httpx

from aegis.domain.errors import EnrichmentError


@dataclass(frozen=True)
class LLMResult:
    """Raw JSON text and usage accounting returned by an LLM provider."""

    raw_text: str
    tokens_used: int
    cost_usd: float


class LLMClient(Protocol):
    """Protocol for LLM providers (API.md §4)."""

    model_id: str

    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 4096,
    ) -> LLMResult: ...


# Conservative blended (input/output) USD cost per 1M tokens for budget guardrails. Each table
# is read only by the client of its own provider: the price comes from who bills the call, never
# from guessing the provider out of the model name.
_OPENAI_COST_PER_1M_USD: tuple[tuple[str, float], ...] = (
    ("gpt-4o-mini", 0.30),
    ("gpt-4.1-mini", 0.80),
    ("gpt-4.1-nano", 0.20),
    ("gpt-4.1", 4.00),
    ("gpt-4o", 5.00),
    ("o3-mini", 2.20),
    ("o4-mini", 2.20),
)
_ANTHROPIC_COST_PER_1M_USD: tuple[tuple[str, float], ...] = (
    ("claude-3-5-haiku", 1.60),
    ("claude-3-5-sonnet", 6.00),
    ("claude-3-7-sonnet", 6.00),
    ("claude-sonnet-4", 6.00),
    ("claude-opus-4", 30.00),
)
# A client for the OpenAI API shape also reaches proxies (OpenRouter, LiteLLM, ...) that serve
# any vendor's models, so it prices Claude names too: pricing them at the default would
# underestimate the spend and let the budget guard act late.
_OPENAI_COMPATIBLE_COST_PER_1M_USD = _OPENAI_COST_PER_1M_USD + _ANTHROPIC_COST_PER_1M_USD
_DEFAULT_COST_PER_1M_USD = 1.00

# Gemini (input, output) USD per 1M text tokens, from ai.google.dev pricing, checked 2026-11-17.
# Flash uses the 2027 rate ($1.50 / $7.50) to stay conservative. Order matters: specific ids
# first, then family fallbacks; any other Gemini model gets the Pro rate. Gemini is reached
# through its OpenAI-compatible endpoint, so only `OpenAICompatibleClient` reads this table.
_GEMINI_COST_PER_1M_USD: tuple[tuple[str, float, float], ...] = (
    ("gemini-2.5-flash-lite", 0.10, 0.40),
    ("gemini-2.5-flash", 0.30, 2.50),
    ("gemini-2.5-pro", 1.25, 10.00),
    ("flash-lite", 0.30, 2.50),
    ("flash", 1.50, 7.50),
    ("", 2.00, 12.00),
)


def _gemini_cost(
    lowered: str, total_tokens: int, input_tokens: int | None, output_tokens: int | None
) -> float | None:
    if "gemini" not in lowered:
        return None
    in_rate, out_rate = next((i, o) for p, i, o in _GEMINI_COST_PER_1M_USD if p in lowered)
    if input_tokens is None or output_tokens is None:
        # No input/output split: price everything at the output rate (upper bound).
        return (total_tokens / 1_000_000) * out_rate
    # Thinking tokens may be counted only in the total; bill any remainder as output.
    billed_output = max(output_tokens, total_tokens - input_tokens)
    return (input_tokens * in_rate + billed_output * out_rate) / 1_000_000


def _blended_cost(table: tuple[tuple[str, float], ...], lowered: str, total_tokens: int) -> float:
    """Price `total_tokens` at the first matching prefix of `table` (default rate if none)."""
    rate = next((r for prefix, r in table if prefix in lowered), _DEFAULT_COST_PER_1M_USD)
    return round((total_tokens / 1_000_000) * rate, 6)


def _is_local_model_name(lowered: str) -> bool:
    """Whether a model id looks like a locally served open model (free of charge)."""
    return "ollama" in lowered or lowered.startswith(("llama", "qwen", "mistral", "deepseek-r1:"))


def _openai_compatible_cost(
    model_id: str, total_tokens: int, input_tokens: int | None, output_tokens: int | None
) -> float:
    """Cost of a call through an OpenAI-compatible endpoint: OpenAI, Gemini and Anthropic tables.

    Gemini models use separate input/output rates when the split is known (otherwise the output
    rate as an upper bound); the other known and unknown models use a conservative blended rate.
    A local model name (vLLM, LM Studio, ... behind `provider = "openai"` plus a base URL) costs
    nothing.
    """
    lowered = model_id.lower()
    if _is_local_model_name(lowered):
        return 0.0
    gemini = _gemini_cost(lowered, total_tokens, input_tokens, output_tokens)
    if gemini is not None:
        return round(gemini, 6)
    return _blended_cost(_OPENAI_COMPATIBLE_COST_PER_1M_USD, lowered, total_tokens)


# No real model call reports anywhere near this many tokens. A larger value is a broken or hostile
# reply, and would overflow the float arithmetic of the cost estimate.
_MAX_REPORTED_TOKENS = 10**12


def _invalid_usage(key: str) -> EnrichmentError:
    return EnrichmentError(f"LLM yanıtında geçersiz `{key}` değeri.")


def _optional_int(usage: dict[str, Any], key: str) -> int | None:
    """Read a token count from a provider `usage` object: None if absent, else 0..1e12.

    JSON from the network may hold `Infinity`, `NaN`, `1e999`, negative or absurd numbers; every
    such value becomes an `EnrichmentError` (one unverified finding), never another exception.
    """
    value = usage.get(key)
    if value is None:
        return None
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError) as exc:
        raise _invalid_usage(key) from exc
    if not 0 <= number <= _MAX_REPORTED_TOKENS:
        raise _invalid_usage(key)
    return number


_MAX_RETRY_DELAY_SEC = 30.0


def _parse_retry_after(raw_value: str | None) -> float | None:
    """Parse a `Retry-After` header (delay-seconds or HTTP-date, RFC 9110 §10.2.3).

    Returns seconds to wait, clamped to `_MAX_RETRY_DELAY_SEC`, or None for a missing, invalid or
    already expired value (the caller then falls back to exponential backoff).
    """
    if not raw_value:
        return None
    value = raw_value.strip()
    seconds: float | None
    try:
        seconds = float(value)
    except ValueError:
        seconds = _seconds_until_http_date(value)
    # `float()` accepts "nan" / "inf"; NaN slips past `<= 0` and `min()` and makes asyncio.sleep
    # raise, which would abort the whole triage run.
    if seconds is None or not math.isfinite(seconds) or seconds <= 0:
        return None
    return min(seconds, _MAX_RETRY_DELAY_SEC)


def _seconds_until_http_date(value: str) -> float | None:
    # A malformed date from the provider must never escape the retry handler: depending on the
    # Python version an out-of-range field raises ValueError or OverflowError (3.12, huge offset).
    try:
        when = parsedate_to_datetime(value)
        if when.tzinfo is None:  # RFC 9110 dates are GMT
            when = when.replace(tzinfo=UTC)
        return (when - datetime.now(UTC)).total_seconds()
    except (TypeError, ValueError, IndexError, OverflowError):
        return None


# The only HTTP statuses worth another attempt: rate limiting (429) and overloaded/failing servers
# (5xx; 529 is Anthropic's "overloaded_error"). They share the longer backoff; a transient network
# error keeps the short one. Every other error status (401, 403, 404, 400, ...) is final: retrying
# cannot change it and only burns the retry delays for each finding. `Retry-After` is defined for
# 429 and 503.
_RETRYABLE_STATUSES = frozenset({429, 500, 502, 503, 504, 529})
_RETRY_AFTER_STATUSES = frozenset({429, 503})


def _retry_delay_seconds(attempt: int, exc: Exception) -> float:
    """Compute retry backoff, honoring `Retry-After` on HTTP 429 and 503 responses.

    Always finite and within [0, `_MAX_RETRY_DELAY_SEC`]: the value is passed to asyncio.sleep.
    """
    delay = _raw_retry_delay(attempt, exc)
    return delay if math.isfinite(delay) else 1.0


def _raw_retry_delay(attempt: int, exc: Exception) -> float:
    if isinstance(exc, httpx.HTTPStatusError):
        status = exc.response.status_code
        if status in _RETRY_AFTER_STATUSES:
            retry_after = _parse_retry_after(exc.response.headers.get("Retry-After"))
            if retry_after is not None:
                return retry_after
        if status in _RETRYABLE_STATUSES:
            return float(min(_MAX_RETRY_DELAY_SEC, 2.0 * (2**attempt)))
    return float(min(15.0, 1.0 * (2**attempt)))


class RequestPacer:
    """Enforce a minimum interval between consecutive provider HTTP requests (HTTP 429 guard).

    Shared by every request a client dispatches, including schema and HTTP retries.

    The interval is enforced against *actual* dispatch: a caller is admitted only when at least
    `min_interval_sec` has passed since the last admitted request, and the admission time is
    recorded atomically. No future slots are reserved, so a delayed waiter cannot send right after
    a later one, and a cancelled waiter leaves nothing behind. State is guarded by a
    `threading.Lock` that is never held across an `await`, so one client can be reused across
    successive or concurrent `asyncio.run` calls.
    """

    def __init__(self, min_interval_sec: float) -> None:
        self._interval = max(0.0, min_interval_sec)
        self._lock = threading.Lock()
        self._last_dispatch: float | None = None

    def _try_admit(self) -> float:
        """Admit the caller now (returns 0.0) or return how long it must wait before retrying."""
        with self._lock:
            now = time.monotonic()
            if self._last_dispatch is not None:
                remaining = self._last_dispatch + self._interval - now
                if remaining > 0.0:
                    return remaining
            self._last_dispatch = now
            return 0.0

    async def wait_turn(self) -> None:
        if self._interval <= 0.0:
            return
        while (delay := self._try_admit()) > 0.0:
            await asyncio.sleep(delay)


def _check_status(resp: httpx.Response) -> None:
    """Raise `HTTPStatusError` for a retryable status, `EnrichmentError` for any other error.

    The final message carries the status code only: not the URL (it may hold a key as a query
    parameter), not the request headers and not the response body.
    """
    if resp.status_code in _RETRYABLE_STATUSES:
        raise httpx.HTTPStatusError(f"HTTP {resp.status_code}", request=resp.request, response=resp)
    if not resp.is_success:
        raise EnrichmentError(
            f"LLM API çağrısı başarısız (HTTP {resp.status_code}, yeniden denenmedi)"
        )


async def _post_with_retries(
    url: str,
    *,
    headers: dict[str, str],
    payload: dict[str, Any],
    timeout_sec: float = 60.0,
    max_retries: int = 3,
    pacer: RequestPacer | None = None,
) -> dict[str, Any]:
    last_exc: Exception | None = None
    async with httpx.AsyncClient(timeout=timeout_sec) as client:
        for attempt in range(max_retries + 1):
            try:
                if pacer is not None:
                    await pacer.wait_turn()
                resp = await client.post(url, headers=headers, json=payload)
                _check_status(resp)
                data = resp.json()
                if not isinstance(data, dict):
                    raise EnrichmentError("LLM yanıtı JSON nesnesi değil.")
                return data
            except (httpx.HTTPError, ValueError) as exc:
                last_exc = exc
                if attempt < max_retries:
                    await asyncio.sleep(_retry_delay_seconds(attempt, exc))
                    continue
                break
    err_detail = f"{type(last_exc).__name__}: {last_exc}" if last_exc else "bilinmeyen hata"
    raise EnrichmentError(f"LLM API çağrısı başarısız ({err_detail})") from last_exc


class OpenAICompatibleClient:
    """Adapter for OpenAI and OpenAI-compatible endpoints (OpenAI, Gemini, local servers).

    Ollama has its own subclass (`OllamaClient`) because it is billed differently.
    """

    def __init__(
        self,
        model_id: str,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        pacer: RequestPacer | None = None,
    ) -> None:
        self.model_id = model_id
        self._api_key = api_key or ""
        self._base_url = (base_url or "https://api.openai.com/v1").rstrip("/")
        self._pacer = pacer

    def _estimate_cost_usd(
        self, total_tokens: int, *, input_tokens: int | None, output_tokens: int | None
    ) -> float:
        """Conservative USD cost of one call, from the OpenAI, Gemini and Anthropic tables."""
        return _openai_compatible_cost(self.model_id, total_tokens, input_tokens, output_tokens)

    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 4096,
    ) -> LLMResult:
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        payload: dict[str, Any] = {
            "model": self.model_id,
            "temperature": 0,
            "max_tokens": max_tokens,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system},
                {"role": "user", "content": user},
            ],
        }
        data = await _post_with_retries(
            f"{self._base_url}/chat/completions",
            headers=headers,
            payload=payload,
            pacer=self._pacer,
        )
        choices = data.get("choices")
        if not choices or not isinstance(choices, list) or not isinstance(choices[0], dict):
            raise EnrichmentError("LLM yanıtında geçerli `choices` bulunamadı.")
        message = choices[0].get("message")
        if not isinstance(message, dict):
            raise EnrichmentError("LLM yanıtında geçerli `message` nesnesi bulunamadı.")
        content = str(message.get("content", ""))
        usage = data.get("usage")
        if usage is not None and not isinstance(usage, dict):
            raise EnrichmentError("LLM yanıtında geçersiz `usage` alanı.")
        usage_dict = usage or {}
        prompt_tokens = _optional_int(usage_dict, "prompt_tokens")
        completion_tokens = _optional_int(usage_dict, "completion_tokens")
        total = _optional_int(usage_dict, "total_tokens")
        if total is None:
            total = (prompt_tokens or 0) + (completion_tokens or 0)
        return LLMResult(
            raw_text=content,
            tokens_used=total,
            cost_usd=self._estimate_cost_usd(
                total, input_tokens=prompt_tokens, output_tokens=completion_tokens
            ),
        )


class OllamaClient(OpenAICompatibleClient):
    """Local Ollama through its OpenAI-compatible endpoint: it runs on the user's machine."""

    def _estimate_cost_usd(
        self, total_tokens: int, *, input_tokens: int | None, output_tokens: int | None
    ) -> float:
        return 0.0


class AnthropicClient:
    """Adapter for Anthropic Messages API."""

    def __init__(
        self,
        model_id: str,
        *,
        api_key: str,
        base_url: str | None = None,
        pacer: RequestPacer | None = None,
    ) -> None:
        self.model_id = model_id
        self._api_key = api_key
        self._base_url = (base_url or "https://api.anthropic.com/v1").rstrip("/")
        self._pacer = pacer

    def _estimate_cost_usd(self, total_tokens: int) -> float:
        """Conservative USD cost of one call, from the Anthropic price table only."""
        return _blended_cost(_ANTHROPIC_COST_PER_1M_USD, self.model_id.lower(), total_tokens)

    async def complete_json(
        self,
        system: str,
        user: str,
        schema: dict[str, Any],
        max_tokens: int = 4096,
    ) -> LLMResult:
        headers = {
            "Content-Type": "application/json",
            "x-api-key": self._api_key,
            "anthropic-version": "2023-06-01",
        }
        payload: dict[str, Any] = {
            "model": self.model_id,
            "temperature": 0,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        data = await _post_with_retries(
            f"{self._base_url}/messages",
            headers=headers,
            payload=payload,
            pacer=self._pacer,
        )
        blocks = data.get("content") or []
        if not isinstance(blocks, list):
            raise EnrichmentError("LLM yanıtında geçersiz `content` listesi.")
        text_parts = [
            str(b.get("text", ""))
            for b in blocks
            if isinstance(b, dict) and b.get("type") == "text"
        ]
        usage = data.get("usage")
        if usage is not None and not isinstance(usage, dict):
            raise EnrichmentError("LLM yanıtında geçersiz `usage` alanı.")
        usage_dict = usage or {}
        tokens = (_optional_int(usage_dict, "input_tokens") or 0) + (
            _optional_int(usage_dict, "output_tokens") or 0
        )
        return LLMResult(
            raw_text="\n".join(text_parts),
            tokens_used=tokens,
            cost_usd=self._estimate_cost_usd(tokens),
        )


def build_llm_client(
    provider: str,
    model_id: str,
    *,
    api_key: str | None = None,
    base_url: str | None = None,
    request_delay_sec: float = 0.0,
) -> LLMClient:
    """Instantiate the configured `LLMClient` adapter.

    `request_delay_sec` sets the minimum spacing between every HTTP request the client sends.
    """
    prov = provider.lower()
    pacer = RequestPacer(request_delay_sec) if request_delay_sec > 0.0 else None
    if prov == "anthropic":
        if not api_key:
            raise EnrichmentError("AEGIS_LLM_API_KEY tanımlı değil (Anthropic).")
        return AnthropicClient(model_id=model_id, api_key=api_key, base_url=base_url, pacer=pacer)

    if prov == "ollama":
        return OllamaClient(
            model_id=model_id,
            api_key=api_key,
            base_url=base_url or "http://localhost:11434/v1",
            pacer=pacer,
        )

    if prov == "openai":
        if not api_key and not base_url:
            raise EnrichmentError("AEGIS_LLM_API_KEY tanımlı değil (OpenAI).")
        return OpenAICompatibleClient(
            model_id=model_id, api_key=api_key, base_url=base_url, pacer=pacer
        )

    raise EnrichmentError(f"Desteklenmeyen LLM sağlayıcısı: {provider}")
