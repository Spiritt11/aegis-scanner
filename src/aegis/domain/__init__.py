"""Pure Python domain models, enums, and error hierarchy for Aegis Scanner."""

from aegis.domain.enums import (
    FailOnThreshold,
    ReportFormat,
    ScanMode,
    Severity,
    SeverityAdjustment,
    TriageStatus,
    Verdict,
)
from aegis.domain.errors import (
    AegisError,
    ConfigError,
    EnrichmentError,
    ScannerError,
    TargetError,
)
from aegis.domain.models import (
    ANALYST_MODEL_ID,
    BudgetSummary,
    Evidence,
    Finding,
    FindingMetadata,
    Location,
    RunMetadata,
    ScanResult,
    ScanSummary,
    TriageVerdict,
    compute_fingerprint,
)

__all__ = [
    "ANALYST_MODEL_ID",
    "AegisError",
    "BudgetSummary",
    "ConfigError",
    "EnrichmentError",
    "Evidence",
    "FailOnThreshold",
    "Finding",
    "FindingMetadata",
    "Location",
    "ReportFormat",
    "RunMetadata",
    "ScanMode",
    "ScanResult",
    "ScanSummary",
    "ScannerError",
    "Severity",
    "SeverityAdjustment",
    "TargetError",
    "TriageStatus",
    "TriageVerdict",
    "Verdict",
    "compute_fingerprint",
]
