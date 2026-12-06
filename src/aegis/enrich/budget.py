"""Token and USD budget tracking for LLM triage."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field

from aegis.domain.models import BudgetSummary


@dataclass
class BudgetGuard:
    """Thread/async-safe budget guard enforcing token and USD limits."""

    max_usd: float = 0.25
    max_tokens: int = 100_000
    tokens_used: int = 0
    cost_usd: float = 0.0
    reserved_tokens: int = 0
    exceeded: bool = False
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    def _spend_reached_limit(self) -> bool:
        """True once *realized* spend (not reservations) has reached a token or USD limit."""
        return (self.max_tokens > 0 and self.tokens_used >= self.max_tokens) or (
            self.max_usd > 0 and self.cost_usd >= self.max_usd
        )

    def _over_token_cap(self, tokens: int) -> bool:
        return self.max_tokens > 0 and tokens > self.max_tokens

    def _admit(self, estimated_tokens: int) -> bool:
        """Shared check of `can_spend` and `try_reserve`; the caller holds the lock.

        `exceeded` is permanent, so it latches only for refusals no released reservation can
        undo: realized spend at a limit, or an estimate that does not fit next to the realized
        spend. A projection that only fails because *other* calls hold reservations refuses this
        call alone; those reservations are released or recorded when their calls finish.
        """
        estimate = max(0, estimated_tokens)
        if self.exceeded:
            return False
        if self._spend_reached_limit() or self._over_token_cap(self.tokens_used + estimate):
            self.exceeded = True
            return False
        return not self._over_token_cap(self.tokens_used + self.reserved_tokens + estimate)

    async def can_spend(self, estimated_tokens: int = 0) -> bool:
        """Check whether another LLM call is allowed within budget."""
        async with self._lock:
            return self._admit(estimated_tokens)

    async def try_reserve(self, estimated_tokens: int) -> bool:
        """Atomically reserve `estimated_tokens` before launching a concurrent LLM call."""
        async with self._lock:
            if not self._admit(estimated_tokens):
                return False
            self.reserved_tokens += max(0, estimated_tokens)
            return True

    async def release_reservation(self, reserved: int) -> None:
        """Release a previously reserved token amount without recording usage."""
        async with self._lock:
            self.reserved_tokens = max(0, self.reserved_tokens - max(0, reserved))

    async def record(self, tokens: int, cost_usd: float, *, reserved: int = 0) -> None:
        """Record actual token and USD usage after an LLM call."""
        async with self._lock:
            self.reserved_tokens = max(0, self.reserved_tokens - max(0, reserved))
            self.tokens_used += max(0, tokens)
            self.cost_usd += max(0.0, cost_usd)
            if self._spend_reached_limit():
                self.exceeded = True

    def summary(self) -> BudgetSummary:
        """Return immutable budget summary for reporting."""
        return BudgetSummary(
            tokens_used=self.tokens_used,
            cost_usd=round(self.cost_usd, 6),
            exceeded=self.exceeded,
        )
