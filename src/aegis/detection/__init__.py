"""Deterministic SAST detection layer (Semgrep adapter & normalizer)."""

from aegis.detection.normalize import normalize_semgrep_results
from aegis.detection.runner import (
    DetectionBackend,
    TargetResolution,
    compute_repo_id,
    resolve_targets,
)
from aegis.detection.semgrep import SemgrepRunner, has_rule_files, iter_rule_files

__all__ = [
    "DetectionBackend",
    "SemgrepRunner",
    "TargetResolution",
    "compute_repo_id",
    "has_rule_files",
    "iter_rule_files",
    "normalize_semgrep_results",
    "resolve_targets",
]
