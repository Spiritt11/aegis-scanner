"""Unit tests for bounded source context extraction (`enrich/context.py`)."""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis.domain.models import Location
from aegis.enrich.context import extract_context

pytestmark = pytest.mark.unit


def _loc(file: str, line: int, col: int = 1, end_line: int | None = None) -> Location:
    return Location(file=file, start_line=line, end_line=end_line or line, start_col=col)


def test_short_lines_are_returned_unchanged(tmp_path: Path) -> None:
    (tmp_path / "a.py").write_text("x = 1\ny = eval(x)\nz = 3\n", encoding="utf-8")
    assert extract_context(tmp_path, _loc("a.py", 2)) == "1: x = 1\n2: y = eval(x)\n3: z = 3"


def test_minified_line_is_cut_around_the_match_column(tmp_path: Path) -> None:
    # DVPWA online run (2026-11-19): 9 findings in vendored minified JS sent whole 80-360 KB files
    # (single lines) to the LLM and exhausted the token budget; 6 findings ended unverified.
    line = "a" * 50_000 + "new RegExp(MARK)" + "b" * 50_000
    (tmp_path / "lib.min.js").write_text(line + "\n", encoding="utf-8")
    ctx = extract_context(tmp_path, _loc("lib.min.js", 1, col=50_001))
    assert ctx.startswith("1: ")
    assert "new RegExp(MARK)" in ctx  # the matched code stays visible
    assert len(ctx) < 1_000
    assert "truncated" in ctx


def test_total_context_is_capped_and_keeps_the_flagged_line(tmp_path: Path) -> None:
    lines = [f"v{i} = '{'x' * 1_000}'" for i in range(300)]
    lines[150] = "flagged = eval(user)"
    (tmp_path / "big.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    ctx = extract_context(tmp_path, _loc("big.py", 151), max_lines=200)
    assert len(ctx) <= 24_000
    assert "151: flagged = eval(user)" in ctx
    numbers = [int(row.split(":", 1)[0]) for row in ctx.splitlines()]
    assert numbers == sorted(numbers)  # still a contiguous, ordered window
    assert numbers == list(range(numbers[0], numbers[-1] + 1))
    assert numbers[0] < 151 < numbers[-1]  # context on both sides of the finding


def test_byte_column_from_semgrep_is_mapped_to_characters(tmp_path: Path) -> None:
    # Semgrep columns are byte offsets: 600 two-byte characters put `eval` at byte col 1210.
    line = 'var a="' + "ş" * 600 + '";eval(q);' + "z" * 2_000
    (tmp_path / "u.js").write_text(line + "\n", encoding="utf-8")
    col = len(line[: line.index("eval")].encode("utf-8")) + 1
    assert "eval(q)" in extract_context(tmp_path, _loc("u.js", 1, col=col))


def test_cap_holds_when_the_finding_itself_is_larger(tmp_path: Path) -> None:
    lines = [f"v{i} = '{'x' * 1_000}'" for i in range(150)]
    (tmp_path / "span.py").write_text("\n".join(lines) + "\n", encoding="utf-8")
    ctx = extract_context(tmp_path, _loc("span.py", 1, end_line=150))
    assert len(ctx) <= 24_000 + 100  # cap plus one truncation marker line
    assert ctx.startswith("1: ")
    assert "truncated" in ctx.splitlines()[-1]


def test_line_numbers_follow_newlines_only(tmp_path: Path) -> None:
    # str.splitlines() also splits on \x0c / \x1c / \x85; Semgrep counts only "\n".
    (tmp_path / "f.py").write_text("a = 1\x0c\nb = eval(x)\r\nc = 3\n", encoding="utf-8")
    ctx = extract_context(tmp_path, _loc("f.py", 2))
    assert "2: b = eval(x)" in ctx.splitlines()


def test_secret_at_eof_without_newline_keeps_the_context(tmp_path: Path) -> None:
    # PR #12 re-review: a PEM block ending the file (no trailing "\n") made raw and redacted line
    # counts differ, and the context silently became "".
    text = (
        "a = eval(x)\nK = '-----BEGIN RSA PRIVATE KEY-----\nMIIBxx\n-----END RSA PRIVATE KEY-----"
    )
    (tmp_path / "k.py").write_text(text, encoding="utf-8")
    ctx = extract_context(tmp_path, _loc("k.py", 1))
    assert ctx.startswith("1: a = eval(x)")
    assert "MIIBxx" not in ctx


def test_byte_column_in_non_utf8_file(tmp_path: Path) -> None:
    # latin-1 bytes decode to U+FFFD (3 UTF-8 bytes); the column must be mapped on the raw bytes.
    raw = b"var a='" + b"\xe9" * 600 + b"';eval(q);" + b"b" * 1_000 + b"\n"
    (tmp_path / "l.js").write_bytes(raw)
    col = raw.index(b"eval") + 1
    assert "eval(q)" in extract_context(tmp_path, _loc("l.js", 1, col=col))
