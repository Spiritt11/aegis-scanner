"""Unit tests for domain models, deterministic sorting, and Semgrep normalization."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from aegis.detection.normalize import normalize_semgrep_results
from aegis.domain.enums import Severity, SeverityAdjustment, TriageStatus
from aegis.domain.models import (
    Finding,
    FindingMetadata,
    Location,
    TriageVerdict,
    compute_fingerprint,
)

pytestmark = pytest.mark.unit


def test_fingerprint_is_deterministic_across_whitespace() -> None:
    fp1 = compute_fingerprint("rule.sqli", "app/db.py", "  cursor.execute( f'SELECT {x}' ) ")
    fp2 = compute_fingerprint("rule.sqli", "app/db.py", "cursor.execute( f'SELECT {x}' )")
    assert fp1 == fp2
    assert fp1.startswith("sha256:")


def test_high_and_critical_never_lowered() -> None:
    meta = FindingMetadata(
        semgrep_version="1.60.0", scanned_at="2026-11-14T00:00:00Z", repo_id="r1"
    )
    high_finding = Finding(
        fingerprint="sha256:1",
        rule_id="r1",
        title="SQLi",
        severity=Severity.HIGH,
        language="python",
        location=Location(file="a.py", start_line=1, end_line=1),
        message="msg",
        metadata=meta,
        triage=TriageVerdict(
            status=TriageStatus.TRIAGED,
            severity_adjustment=SeverityAdjustment.LOWER,
        ),
    )
    med_finding = Finding(
        fingerprint="sha256:2",
        rule_id="r2",
        title="Weak hash",
        severity=Severity.MEDIUM,
        language="python",
        location=Location(file="a.py", start_line=2, end_line=2),
        message="msg",
        metadata=meta,
        triage=TriageVerdict(
            status=TriageStatus.TRIAGED,
            severity_adjustment=SeverityAdjustment.LOWER,
        ),
    )
    assert high_finding.effective_severity() is Severity.HIGH
    assert med_finding.effective_severity() is Severity.LOW


def test_normalize_semgrep_results_sorts_deterministically(tmp_path: Path) -> None:
    fixture = Path("tests/fixtures/semgrep/sample_findings.json")
    raw = json.loads(fixture.read_text(encoding="utf-8"))

    findings = normalize_semgrep_results(
        raw,
        semgrep_version="1.60.0",
        scanned_at="2026-11-14T00:00:00Z",
        repo_id="sha256:repo",
        root=tmp_path,
    )
    assert len(findings) == 2
    assert [f.location.file for f in findings] == ["app/auth.py", "app/db.py"]
    assert findings[0].severity is Severity.MEDIUM
    assert findings[1].severity is Severity.HIGH
    assert findings[1].cwe == "CWE-89"
    assert findings[1].triage.status is TriageStatus.SKIPPED


def _raw_result(
    check_id: str, *, severity: str = "ERROR", cwe: str | None = None
) -> dict[str, Any]:
    metadata: dict[str, Any] = {"cwe": [cwe]} if cwe else {}
    return {
        "results": [
            {
                "check_id": check_id,
                "path": "app.py",
                "start": {"line": 3, "col": 1},
                "end": {"line": 3, "col": 20},
                "extra": {
                    "message": "msg",
                    "severity": severity,
                    "lines": "subprocess.Popen(cmd, encoding='utf-8')",
                    "metadata": metadata,
                },
            }
        ]
    }


def _normalize_one(raw: dict[str, Any], root: Path) -> Severity:
    findings = normalize_semgrep_results(
        raw, semgrep_version="1", scanned_at="t", repo_id="r", root=root
    )
    assert len(findings) == 1
    return findings[0].severity


def test_runtime_compatibility_rule_is_informational(tmp_path: Path) -> None:
    # Field test 2026-11-18: Semgrep's `python36-compatibility-Popen*` rules (ERROR) showed up as
    # top-priority HIGH findings although they only warn about Python < 3.6.
    raw = _raw_result("python.lang.compatibility.python36.python36-compatibility-Popen1")
    assert _normalize_one(raw, tmp_path) is Severity.INFO


def test_compatibility_downgrade_is_narrow(tmp_path: Path) -> None:
    # A rule carrying a CWE is a security rule, whatever its namespace.
    with_cwe = _raw_result("python.lang.compatibility.custom.rule", cwe="CWE-78: OS Command")
    assert _normalize_one(with_cwe, tmp_path) is Severity.HIGH
    # The prefix must match exactly, not merely appear inside the rule id.
    lookalike = _raw_result("custom.python.lang.compatibility.rule")
    assert _normalize_one(lookalike, tmp_path) is Severity.HIGH
    assert _normalize_one(_raw_result("python.lang.security.audit.x"), tmp_path) is Severity.HIGH


def _hit(
    check_id: str,
    start: int,
    end: int,
    *,
    severity: str = "ERROR",
    cwe: str | None = "CWE-78",
    path: str = "main.py",
    cols: tuple[int, int] = (1, 2),
) -> dict[str, Any]:
    return {
        "check_id": check_id,
        "path": path,
        "start": {"line": start, "col": cols[0]},
        "end": {"line": end, "col": cols[1]},
        "extra": {
            "message": check_id,
            "severity": severity,
            "lines": f"code at {start}",
            "metadata": {"cwe": [cwe]} if cwe else {},
        },
    }


def _rules(raw_results: list[dict[str, Any]], root: Path) -> list[tuple[str, int]]:
    findings = normalize_semgrep_results(
        {"results": raw_results}, semgrep_version="1", scanned_at="t", repo_id="r", root=root
    )
    return [(f.rule_id, f.location.start_line) for f in findings]


_AEGIS_SHELL = "aegis.python.security.subprocess-shell-true"
_REGISTRY_SHELL = "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"


def test_overlapping_same_cwe_findings_from_two_rules_are_merged(tmp_path: Path) -> None:
    # Field test 2026-11-18 (4): one `Popen(..., shell=True)` call spanning lines 94-103 was
    # reported by the bundled rule (94-103) and by the registry rule (96), i.e. twice.
    hits = [
        _hit(_REGISTRY_SHELL, 96, 96, cwe="CWE-78: Improper Neutralization of ..."),
        _hit(_AEGIS_SHELL, 94, 103, cwe="CWE-78"),
    ]
    assert _rules(hits, tmp_path) == [(_AEGIS_SHELL, 94)]
    assert _rules(list(reversed(hits)), tmp_path) == [(_AEGIS_SHELL, 94)]  # order-independent


def test_merge_keeps_the_more_severe_finding(tmp_path: Path) -> None:
    hits = [
        _hit("aegis.python.security.pickle-loads", 101, 101, severity="WARNING", cwe="CWE-502"),
        _hit("python.lang.x.pickle-critical", 101, 101, severity="ERROR", cwe="CWE-502"),
    ]
    assert _rules(hits, tmp_path) == [("python.lang.x.pickle-critical", 101)]


def test_findings_are_not_merged_without_a_shared_cwe_and_overlap(tmp_path: Path) -> None:
    distinct = [
        _hit(_AEGIS_SHELL, 10, 10, cwe="CWE-78"),
        _hit("python.lang.x.eval", 10, 10, cwe="CWE-95"),  # same line, other CWE
        _hit(_REGISTRY_SHELL, 20, 20, cwe="CWE-78"),  # same CWE, no overlap
        _hit("python.lang.x.nocwe-a", 30, 30, cwe=None),  # no CWE at all
        _hit("python.lang.x.nocwe-b", 30, 30, cwe=None),
        _hit(_AEGIS_SHELL, 40, 40, cwe="CWE-78", path="other.py"),  # other file
        _hit(_REGISTRY_SHELL, 40, 40, cwe="CWE-78"),
    ]
    assert len(_rules(distinct, tmp_path)) == 7


def test_two_matches_of_the_same_rule_are_never_merged(tmp_path: Path) -> None:
    hits = [_hit(_AEGIS_SHELL, 5, 6), _hit(_AEGIS_SHELL, 6, 7)]
    assert _rules(hits, tmp_path) == [(_AEGIS_SHELL, 5), (_AEGIS_SHELL, 6)]


def test_separate_calls_on_one_line_are_not_merged(tmp_path: Path) -> None:
    # Qodo PR #8: `eval(user_input); exec(other_input)` — two calls, same line, same CWE.
    bundled_pair = [
        _hit("aegis.python.security.eval-usage", 7, 7, cwe="CWE-95", cols=(1, 16)),
        _hit("aegis.python.security.exec-usage", 7, 7, cwe="CWE-95", cols=(18, 35)),
    ]
    assert len(_rules(bundled_pair, tmp_path)) == 2
    # Bundled vs registry rule, but disjoint spans on the same line: still two calls.
    mixed_disjoint = [
        _hit("aegis.python.security.eval-usage", 7, 7, cwe="CWE-95", cols=(1, 16)),
        _hit("python.lang.security.audit.exec-detected", 7, 7, cwe="CWE-95", cols=(18, 35)),
    ]
    assert len(_rules(mixed_disjoint, tmp_path)) == 2


def test_two_bundled_rules_are_never_merged_even_when_nested(tmp_path: Path) -> None:
    nested = [
        _hit("aegis.python.security.eval-usage", 7, 7, cwe="CWE-95", cols=(1, 30)),
        _hit("aegis.python.security.exec-usage", 7, 7, cwe="CWE-95", cols=(6, 20)),
    ]
    assert len(_rules(nested, tmp_path)) == 2


def test_two_registry_rules_are_not_merged(tmp_path: Path) -> None:
    # Only the bundled-vs-registry overlap introduced by running both sets is merged.
    hits = [
        _hit("python.lang.x.rule-a", 7, 7, cwe="CWE-78"),
        _hit("python.lang.y.rule-b", 7, 7, cwe="CWE-78"),
    ]
    assert len(_rules(hits, tmp_path)) == 2


def test_relative_paths_keep_leading_dot_directories(tmp_path: Path) -> None:
    # `lstrip("./")` stripped every leading "." and "/" (".github/x.py" -> "github/x.py").
    hits = [
        _hit("python.lang.x.a", 1, 1, path=".github/scripts/x.py"),
        _hit("python.lang.x.b", 1, 1, path="./app/y.py"),
    ]
    findings = normalize_semgrep_results(
        {"results": hits}, semgrep_version="1", scanned_at="t", repo_id="r", root=tmp_path
    )
    assert sorted(f.location.file for f in findings) == [".github/scripts/x.py", "app/y.py"]


@pytest.mark.parametrize(("value", "expected"), [("flagged-line", "flagged-line"), ("x", None)])
def test_rule_exposure_metadata_is_normalized(
    tmp_path: Path, value: str, expected: str | None
) -> None:
    hit = _hit("aegis.python.sqlite.trace-callback-logs-queries", 3, 3, cwe="CWE-532")
    hit["extra"]["metadata"]["aegis_exposure"] = value
    findings = normalize_semgrep_results(
        {"results": [hit]}, semgrep_version="1", scanned_at="t", repo_id="r", root=tmp_path
    )
    assert findings[0].exposure == expected
