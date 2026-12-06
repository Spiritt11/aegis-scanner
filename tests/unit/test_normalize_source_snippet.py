"""Snippet and fingerprint fallback when Semgrep hides the matched code ("requires login")."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from aegis.detection import normalize as normalize_module
from aegis.detection.normalize import (
    _MAX_SNIPPET_CHARS,
    _MAX_SNIPPET_LINES,
    normalize_semgrep_results,
)
from aegis.domain.models import Finding, compute_fingerprint

pytestmark = pytest.mark.unit

# Semgrep 1.185.0 without `semgrep login` puts this text in every result's `extra.lines`.
_PLACEHOLDER = "requires login"
_RULE = "py.eval"


def _login_hit(line: int, *, end: int | None = None, path: str = "app.py") -> dict[str, Any]:
    return {
        "check_id": _RULE,
        "path": path,
        "start": {"line": line, "col": 1},
        "end": {"line": end or line, "col": 8},
        "extra": {"message": "eval", "severity": "ERROR", "lines": _PLACEHOLDER},
    }


def _normalize(hits: list[dict[str, Any]], root: Path) -> list[Finding]:
    return normalize_semgrep_results(
        {"results": hits}, semgrep_version="1", scanned_at="t", repo_id="r", root=root
    )


def _by_snippet(findings: list[Finding]) -> dict[str, Finding]:
    return {f.evidence[0].snippet: f for f in findings}


def test_fingerprint_comes_from_source_line_when_semgrep_hides_it(tmp_path: Path) -> None:
    # Before: the fingerprint depended only on rule, file and occurrence order, so a new finding at
    # the top of a file moved every later decision/cache entry onto different code.
    source = tmp_path / "app.py"
    source.write_text("eval(a)\nx = 1\neval(b)\n", encoding="utf-8")
    before = _by_snippet(_normalize([_login_hit(1), _login_hit(3)], tmp_path))
    assert set(before) == {"eval(a)", "eval(b)"}
    assert before["eval(a)"].fingerprint == compute_fingerprint(_RULE, "app.py", "eval(a)")
    assert before["eval(a)"].fingerprint != before["eval(b)"].fingerprint

    # A new finding on top shifts the other two by one line; their identity must not change.
    source.write_text("eval(c)\neval(a)\nx = 1\neval(b)\n", encoding="utf-8")
    after = _by_snippet(_normalize([_login_hit(1), _login_hit(2), _login_hit(4)], tmp_path))
    assert set(after) == {"eval(a)", "eval(b)", "eval(c)"}
    assert after["eval(a)"].fingerprint == before["eval(a)"].fingerprint
    assert after["eval(b)"].fingerprint == before["eval(b)"].fingerprint
    assert after["eval(c)"].fingerprint not in {f.fingerprint for f in before.values()}


@pytest.mark.parametrize("placeholder", ["", "  \n", "REQUIRES LOGIN", "  Requires \t login\n"])
def test_empty_or_placeholder_lines_are_read_from_source(tmp_path: Path, placeholder: str) -> None:
    (tmp_path / "app.py").write_text("    eval(a)\r\n", encoding="utf-8")  # CRLF + indentation
    hit = _login_hit(1)
    hit["extra"]["lines"] = placeholder
    [finding] = _normalize([hit], tmp_path)
    assert finding.evidence[0].snippet == "eval(a)"
    assert finding.fingerprint == compute_fingerprint(_RULE, "app.py", "eval(a)")


def test_real_snippet_is_never_replaced_by_the_source_file(tmp_path: Path) -> None:
    # Backward compatible: a logged-in Semgrep (or older versions) keeps its own `extra.lines`.
    (tmp_path / "app.py").write_text("something_else()\n", encoding="utf-8")
    hit = _login_hit(1)
    hit["extra"]["lines"] = "  eval(user_input)  "
    [finding] = _normalize([hit], tmp_path)
    assert finding.evidence[0].snippet == "eval(user_input)"
    assert finding.fingerprint == compute_fingerprint(_RULE, "app.py", "eval(user_input)")


def test_multi_line_match_uses_the_whole_reported_range(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("x = 1\nrun(\n    a,\n)\ny = 2\n", encoding="utf-8")
    [finding] = _normalize([_login_hit(2, end=4)], tmp_path)
    assert finding.evidence[0].snippet == "run(\n    a,\n)"
    assert finding.fingerprint == compute_fingerprint(_RULE, "app.py", "run(")


def test_source_snippet_is_bounded_in_lines_and_characters(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("\n".join(f"line_{i}()" for i in range(500)), encoding="utf-8")
    (tmp_path / "min.js").write_text("a" * 10 * _MAX_SNIPPET_CHARS, encoding="utf-8")
    long_range, minified = _normalize(
        [_login_hit(1, end=500), _login_hit(1, path="min.js")], tmp_path
    )
    assert long_range.evidence[0].snippet.splitlines()[-1] == f"line_{_MAX_SNIPPET_LINES - 1}()"
    assert len(minified.evidence[0].snippet) == _MAX_SNIPPET_CHARS


def test_each_source_file_is_read_once_per_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "app.py").write_text("eval(a)\neval(b)\neval(c)\n", encoding="utf-8")
    reads: list[str] = []
    real_read = normalize_module._read_source_lines

    def counting_read(raw_path: str, root: Path) -> list[str] | None:
        reads.append(raw_path)
        return real_read(raw_path, root)

    monkeypatch.setattr(normalize_module, "_read_source_lines", counting_read)
    findings = _normalize([_login_hit(1), _login_hit(2), _login_hit(3)], tmp_path)
    assert sorted(f.evidence[0].snippet for f in findings) == ["eval(a)", "eval(b)", "eval(c)"]
    assert reads == ["app.py"]


def _unreadable_cases(tmp_path: Path) -> tuple[Path, dict[str, dict[str, Any]]]:
    """A repo root plus hits whose source is outside the root or cannot be read."""
    root = tmp_path / "repo"
    root.mkdir()
    (root / "short.py").write_text("eval(a)\n", encoding="utf-8")
    (root / "adir").mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("TOP_SECRET_VALUE\n", encoding="utf-8")
    (root / "link.py").symlink_to(secret)
    (root / "loop.py").symlink_to(root / "loop.py")
    cases = {
        "escapes with ..": _login_hit(1, path="../secret.txt"),
        "absolute outside": _login_hit(1, path=str(secret)),
        "symlink outside": _login_hit(1, path="link.py"),
        "missing file": _login_hit(1, path="nope.py"),
        "directory": _login_hit(1, path="adir"),
        "empty path": _login_hit(1, path=""),
        "symlink loop": _login_hit(1, path="loop.py"),
        "NUL in path": _login_hit(1, path="bad\0name.py"),
        "line past EOF": _login_hit(99, path="short.py"),
        "line zero": _login_hit(0, path="short.py"),
    }
    return root, cases


def test_unreadable_or_escaping_source_keeps_the_previous_behavior(tmp_path: Path) -> None:
    root, cases = _unreadable_cases(tmp_path)
    for name, hit in cases.items():
        [finding] = _normalize([hit], root)
        assert finding.evidence[0].snippet == _PLACEHOLDER, name
        assert finding.fingerprint.startswith("sha256:"), name


def test_non_utf8_source_is_decoded_with_replacement(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_bytes(b"eval(\xff)\n")
    [finding] = _normalize([_login_hit(1)], tmp_path)
    assert finding.evidence[0].snippet == "eval(�)"
