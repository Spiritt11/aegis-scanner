"""Unit tests for the single source of severity order and the `is_severe` predicate."""

from __future__ import annotations

import pytest

from aegis.domain.enums import SEVERITY_ASCENDING, SUMMARY_SEVERITIES, Severity

pytestmark = pytest.mark.unit


def test_ascending_order_covers_every_severity_once() -> None:
    assert SEVERITY_ASCENDING == (
        Severity.INFO,
        Severity.LOW,
        Severity.MEDIUM,
        Severity.HIGH,
        Severity.CRITICAL,
    )
    assert set(SEVERITY_ASCENDING) == set(Severity)
    assert len(SEVERITY_ASCENDING) == len(Severity)


def test_rank_is_the_position_in_the_ascending_order() -> None:
    assert [s.rank for s in SEVERITY_ASCENDING] == [0, 1, 2, 3, 4]


@pytest.mark.parametrize(
    ("severity", "expected"),
    [
        (Severity.INFO, False),
        (Severity.LOW, False),
        (Severity.MEDIUM, False),
        (Severity.HIGH, True),
        (Severity.CRITICAL, True),
    ],
)
def test_is_severe_is_true_only_for_high_and_critical(severity: Severity, expected: bool) -> None:
    assert severity.is_severe is expected


def test_summary_severities_are_most_severe_first_without_info() -> None:
    # The key order of `ScanSummary.by_severity` is part of the JSON report bytes.
    assert SUMMARY_SEVERITIES == (
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
    )
    assert [s.value for s in SUMMARY_SEVERITIES] == ["critical", "high", "medium", "low"]
