"""Domain enumerations for Aegis Scanner."""

from enum import StrEnum


class Severity(StrEnum):
    """Normalized finding severity."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        """Numeric rank for comparison (higher = more severe)."""
        return _SEVERITY_RANK[self]

    @property
    def is_severe(self) -> bool:
        """True for `high` and `critical`: the levels triage may never lower or suppress."""
        return self.rank >= _SEVERITY_RANK[Severity.HIGH]


SEVERITY_ASCENDING: tuple[Severity, ...] = (
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)
"""Every severity from least to most severe: the one place the order is defined."""

_SEVERITY_RANK: dict[Severity, int] = {s: rank for rank, s in enumerate(SEVERITY_ASCENDING)}

SUMMARY_SEVERITIES: tuple[Severity, ...] = tuple(
    s for s in reversed(SEVERITY_ASCENDING) if s is not Severity.INFO
)
"""Severities counted in `ScanSummary.by_severity`, most severe first.

The JSON report schema has no `info` key, so `info` is left out.
"""


class FailOnThreshold(StrEnum):
    """CI gate threshold for `--fail-on`."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    def min_rank(self) -> int | None:
        """Return minimum severity rank that triggers failure, or None for 'none'."""
        if self is FailOnThreshold.NONE:
            return None
        return Severity(self.value).rank


class TriageStatus(StrEnum):
    """Status of LLM triage for a finding."""

    TRIAGED = "triaged"
    SKIPPED = "skipped"
    UNVERIFIED = "unverified"


class Verdict(StrEnum):
    """LLM triage classification verdict."""

    TRUE_POSITIVE = "true_positive"
    FALSE_POSITIVE = "false_positive"
    UNCERTAIN = "uncertain"


class SeverityAdjustment(StrEnum):
    """LLM-suggested severity adjustment."""

    KEEP = "keep"
    RAISE = "raise"
    LOWER = "lower"


class ReportFormat(StrEnum):
    """Supported output report formats."""

    JSON = "json"
    SARIF = "sarif"
    MD = "md"


class ScanMode(StrEnum):
    """Execution mode for a scan run."""

    ONLINE = "online"
    OFFLINE = "offline"
    NO_LLM = "no_llm"
