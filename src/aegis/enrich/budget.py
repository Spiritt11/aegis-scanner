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

    async def can_spend(self, estimated_tokens: int = 0) -> bool:
        """Check whether another LLM call is allowed within budget."""
        async with self._lock:
            if self.exceeded:
                return False
            projected = self.tokens_used + self.reserved_tokens + estimated_tokens
            if self.max_tokens > 0 and projected > self.max_tokens:
                self.exceeded = True
                return False
            if self.max_usd > 0 and self.cost_usd >= self.max_usd:
                self.exceeded = True
                return False
            return True

    async def try_reserve(self, estimated_tokens: int) -> bool:
        """Atomically reserve `estimated_tokens` before launching a concurrent LLM call."""
        async with self._lock:
            if self.exceeded:
                return False
            projected = self.tokens_used + self.reserved_tokens + max(0, estimated_tokens)
            if self.max_tokens > 0 and projected > self.max_tokens:
                self.exceeded = True
                return False
            if self.max_usd > 0 and self.cost_usd >= self.max_usd:
                self.exceeded = True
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
            if (self.max_tokens > 0 and self.tokens_used >= self.max_tokens) or (
                self.max_usd > 0 and self.cost_usd >= self.max_usd
            ):
                self.exceeded = True

    def summary(self) -> BudgetSummary:
        """Return immutable budget summary for reporting."""
        return BudgetSummary(
            tokens_used=self.tokens_used,
            cost_usd=round(self.cost_usd, 6),
            exceeded=self.exceeded,
        )
