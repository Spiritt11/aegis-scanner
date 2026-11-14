"""Optional CrewAI triage wrapper delegating to deterministic `triage_finding`."""

from __future__ import annotations

from dataclasses import dataclass

from aegis.domain.errors import EnrichmentError
from aegis.domain.models import Finding
from aegis.enrich.budget import BudgetGuard
from aegis.enrich.llm import LLMClient
from aegis.enrich.triage import TriageOutcome, triage_finding


@dataclass
class TriageCrew:
    """Thin optional CrewAI orchestrator (ARCHITECTURE.md §6.1).

    CrewAI is an optional accelerator; core triage logic always runs through
    `triage_finding()` to preserve schema validation and security guarantees.
    """

    client: LLMClient
    budget: BudgetGuard
    min_confidence: float = 0.6

    @staticmethod
    def is_available() -> bool:
        """Return True if optional `crewai` package is installed."""
        try:
            import crewai  # type: ignore[import-not-found]  # noqa: F401
        except ImportError:
            return False
        return True

    async def triage_batch(
        self,
        items: list[tuple[Finding, str, list[str] | None]],
    ) -> list[TriageOutcome]:
        """Triage a batch of `(finding, context, similar_decisions)` tuples."""
        if not self.is_available():
            raise EnrichmentError(
                "CrewAI kurulu değil (`pip install -e '.[crew]'`). "
                "Varsayılan triyaj yolu kullanılmalıdır."
            )

        outcomes: list[TriageOutcome] = []
        for finding, context, similar in items:
            outcome = await triage_finding(
                finding,
                context,
                client=self.client,
                budget=self.budget,
                min_confidence=self.min_confidence,
                similar_decisions=similar,
            )
            outcomes.append(outcome)
        return outcomes
