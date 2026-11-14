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
    exceeded: bool = False
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, repr=False)

    async def can_spend(self, estimated_tokens: int = 0) -> bool:
        """Check whether another LLM call is allowed within budget."""
        async with self._lock:
            if self.exceeded:
                return False
            if self.max_tokens > 0 and (self.tokens_used + estimated_tokens) > self.max_tokens:
                self.exceeded = True
                return False
            if self.max_usd > 0 and self.cost_usd >= self.max_usd:
                self.exceeded = True
                return False
            return True

    async def record(self, tokens: int, cost_usd: float) -> None:
        """Record actual token and USD usage after an LLM call."""
        async with self._lock:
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
