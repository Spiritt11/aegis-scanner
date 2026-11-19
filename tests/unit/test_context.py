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
    assert "kırpıldı" in ctx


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
