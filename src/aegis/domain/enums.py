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


_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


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
