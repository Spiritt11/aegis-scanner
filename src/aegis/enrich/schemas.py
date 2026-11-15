"""Strict Pydantic v2 schemas for LLM triage JSON output validation."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field

from aegis.domain.enums import SeverityAdjustment, Verdict


class TriageEvidenceSchema(BaseModel):
    """Single evidence reference returned by the LLM."""

    model_config = ConfigDict(extra="forbid")

    file: str = Field(min_length=1, max_length=500)
    lines: str = Field(min_length=1, max_length=64)
    kind: str = Field(default="trace", pattern=r"^(source|sink|trace|match)$")


class TriageResponseSchema(BaseModel):
    """Validated JSON contract for LLM triage responses (ARCHITECTURE.md §6.2)."""

    model_config = ConfigDict(extra="forbid")

    verdict: Verdict
    confidence: float = Field(ge=0.0, le=1.0)
    cwe: str | None = Field(default=None, max_length=32)
    severity_adjustment: SeverityAdjustment = SeverityAdjustment.KEEP
    rationale: str = Field(min_length=1, max_length=4000)
    evidence: list[TriageEvidenceSchema] = Field(default_factory=list, max_length=20)
    remediation: str = Field(default="", max_length=4000)
