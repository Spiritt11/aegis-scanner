"""Domain exception hierarchy for Aegis Scanner."""


class AegisError(Exception):
    """Base exception for all Aegis errors."""

    exit_code: int = 1

    def __init__(self, message: str) -> None:
        super().__init__(message)
        self.message = message


class ConfigError(AegisError):
    """Invalid user configuration or environment settings."""

    exit_code: int = 2


class TargetError(AegisError):
    """Target path does not exist or cannot be read."""

    exit_code: int = 2


class ScannerError(AegisError):
    """Underlying SAST scanner missing, timed out, or produced invalid output."""

    exit_code: int = 3


class EnrichmentError(AegisError):
    """Non-fatal error in LLM triage or ChromaDB persistence."""

    exit_code: int = 0
