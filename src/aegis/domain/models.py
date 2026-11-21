"""Core domain data models for Aegis Scanner."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from aegis.domain.enums import (
    ScanMode,
    Severity,
    SeverityAdjustment,
    TriageStatus,
    Verdict,
)

ANALYST_MODEL_ID = "analyst"
"""`TriageVerdict.model_id` marker for human analyst overrides."""

EXPOSURE_FLAGGED_LINE = "flagged-line"
"""`Finding.exposure`: the flagged line itself is the weakness (no attacker source to cite).

Declared by a rule's `metadata.aegis_exposure`. It only lets a cited true_positive stand without
a separate source; it never suppresses or lowers a finding.
"""


def compute_fingerprint(
    rule_id: str,
    file_path: str,
    code_line: str,
    *,
    occurrence: int = 0,
) -> str:
    """Compute a deterministic SHA-256 fingerprint for a finding.

    Line numbers are intentionally excluded so minor line shifts do not break
    baseline comparisons; `occurrence` disambiguates identical lines in one file.
    """
    normalized_code = " ".join(code_line.split())
    suffix = f"\0{occurrence}" if occurrence > 0 else ""
    payload = f"{rule_id}\0{file_path}\0{normalized_code}{suffix}".encode("utf-8", errors="replace")
    digest = hashlib.sha256(payload).hexdigest()
    return f"sha256:{digest}"


@dataclass(frozen=True)
class Location:
    """Source location of a finding."""

    file: str
    start_line: int
    end_line: int
    start_col: int = 1
    end_col: int = 1


@dataclass(frozen=True)
class Evidence:
    """Supporting code evidence (source, sink, or match snippet)."""

    kind: str
    file: str
    lines: str
    snippet: str = ""


@dataclass(frozen=True)
class TriageVerdict:
    """LLM triage result attached to a finding."""

    status: TriageStatus
    verdict: Verdict | None = None
    confidence: float | None = None
    severity_adjustment: SeverityAdjustment | None = None
    rationale: str = ""
    remediation: str = ""
    evidence: tuple[Evidence, ...] = ()
    model_id: str | None = None
    schema_ok: bool | None = None

    @classmethod
    def skipped(cls) -> TriageVerdict:
        """Create a skipped triage verdict (e.g., `--no-llm` or `--offline`)."""
        return cls(status=TriageStatus.SKIPPED)

    @classmethod
    def unverified(cls, rationale: str = "", model_id: str | None = None) -> TriageVerdict:
        """Create an unverified triage verdict (e.g., schema error or budget exceeded)."""
        return cls(
            status=TriageStatus.UNVERIFIED,
            rationale=rationale,
            model_id=model_id,
            schema_ok=False if model_id else None,
        )


@dataclass(frozen=True)
class FindingMetadata:
    """Provenance metadata for a finding."""

    semgrep_version: str
    scanned_at: str
    repo_id: str
    source: str = "semgrep"


_SEVERITY_SEQUENCE: tuple[Severity, ...] = (
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)


@dataclass
class Finding:
    """Normalized security finding produced by deterministic detection."""

    fingerprint: str
    rule_id: str
    title: str
    severity: Severity
    language: str
    location: Location
    message: str
    metadata: FindingMetadata
    cwe: str | None = None
    owasp: str | None = None
    evidence: tuple[Evidence, ...] = ()
    triage: TriageVerdict = field(default_factory=TriageVerdict.skipped)
    schema_version: str = "1"
    exposure: str | None = None

    def sort_key(self) -> tuple[str, int, str, str]:
        """Deterministic sort key per ARCHITECTURE.md §5.1."""
        return (self.location.file, self.location.start_line, self.rule_id, self.fingerprint)

    def is_informational(self) -> bool:
        """True for `info` findings (e.g. runtime-compatibility notes): not security issues.

        They are kept in reports but not sent to LLM triage nor listed as prioritized findings.
        """
        return self.severity is Severity.INFO

    def is_suppressed(self) -> bool:
        """Return True if this finding is excluded from `--fail-on` and prioritized output.

        Security policy: only an analyst override may suppress a `high`/`critical`
        finding as `false_positive`; an LLM verdict alone never can.
        """
        if self.triage.verdict is not Verdict.FALSE_POSITIVE:
            return False
        if self.severity in (Severity.HIGH, Severity.CRITICAL):
            return self.triage.model_id == ANALYST_MODEL_ID
        return True

    def effective_severity(self) -> Severity:
        """Return effective severity after triage adjustment.

        Security policy (API.md §2.1): high/critical findings are never lowered.
        """
        adj = self.triage.severity_adjustment
        if adj is None or adj is SeverityAdjustment.KEEP:
            return self.severity

        idx = _SEVERITY_SEQUENCE.index(self.severity)
        if adj is SeverityAdjustment.RAISE:
            return _SEVERITY_SEQUENCE[min(idx + 1, len(_SEVERITY_SEQUENCE) - 1)]

        # LOWER
        if self.severity in (Severity.HIGH, Severity.CRITICAL):
            return self.severity
        return _SEVERITY_SEQUENCE[max(idx - 1, 0)]


@dataclass(frozen=True)
class BudgetSummary:
    """Token and USD usage for a scan run."""

    tokens_used: int = 0
    cost_usd: float = 0.0
    exceeded: bool = False


@dataclass(frozen=True)
class RunMetadata:
    """Execution metadata for a scan run."""

    started_at: str
    duration_ms: int
    target: str
    mode: ScanMode
    semgrep_version: str
    llm_model: str | None = None
    budget: BudgetSummary = field(default_factory=BudgetSummary)


@dataclass(frozen=True)
class ScanSummary:
    """Aggregated counts for a scan result."""

    total: int
    by_severity: dict[str, int]
    by_verdict: dict[str, int]


@dataclass
class ScanResult:
    """Top-level output of a scan pipeline execution."""

    run: RunMetadata
    summary: ScanSummary
    findings: list[Finding]
    warnings: list[str] = field(default_factory=list)
    schema_version: str = "1"
    tool_name: str = "aegis"
    tool_version: str = "0.2.0"
