"""Unit tests for bounded source context extraction (`enrich/context.py`)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from aegis.domain.models import Location
from aegis.enrich import context
from aegis.enrich.context import extract_context, extract_project_runtime_info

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


@pytest.mark.parametrize(
    "content",
    ["[]", '"x"', "42", "null", "true", '[{"engines": {"node": ">=18"}}]', '{"engines": []}'],
)
def test_package_json_that_is_not_an_object_with_engines_is_ignored(
    tmp_path: Path, content: str
) -> None:
    # `json.loads` returned a list/str/number and `data.get` raised AttributeError, which crashed
    # every LLM scan of a repository carrying such a package.json.
    (tmp_path / "package.json").write_text(content, encoding="utf-8")
    assert extract_project_runtime_info(tmp_path) == ""


def test_non_string_engine_values_are_skipped(tmp_path: Path) -> None:
    (tmp_path / "package.json").write_text(
        '{"engines": {"node": ">=18", "npm": 9, "x": null}}', encoding="utf-8"
    )
    assert extract_project_runtime_info(tmp_path) == "node-engines=(node=>=18)"


def test_deeply_nested_manifests_do_not_abort_the_scan(tmp_path: Path) -> None:
    # json.loads / tomllib raise RecursionError (not ValueError) on absurd nesting.
    (tmp_path / "package.json").write_text("[" * 100_000 + "]" * 100_000, encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(
        "a = " + "[" * 100_000 + "]" * 100_000, encoding="utf-8"
    )
    assert extract_project_runtime_info(tmp_path) == ""


def test_runtime_info_is_bounded(tmp_path: Path) -> None:
    # A 2 MB `engines` string was copied into the prompt of every finding.
    (tmp_path / "package.json").write_text(
        json.dumps({"engines": {"node": "9" * 2_000_000}}), encoding="utf-8"
    )
    info = extract_project_runtime_info(tmp_path)
    assert info.startswith("node-engines=(node=999")
    assert len(info) < 100_000
    assert len(info) <= context._MAX_RUNTIME_INFO_CHARS
    assert info.endswith("[truncated]")


def test_short_runtime_info_is_not_marked_truncated(tmp_path: Path) -> None:
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nrequires-python = ">=3.11"\n', encoding="utf-8"
    )
    (tmp_path / "package.json").write_text('{"engines": {"node": ">=18"}}', encoding="utf-8")
    assert extract_project_runtime_info(tmp_path) == (
        "requires-python=>=3.11; node-engines=(node=>=18)"
    )


def test_runtime_info_is_redacted_before_it_is_cut(tmp_path: Path) -> None:
    # A token straddling the cut must not survive as a fragment no redaction pattern matches.
    prefix = "node-engines=(node="
    pad = context._MAX_RUNTIME_INFO_CHARS - len(context._RUNTIME_INFO_TRUNCATED) - len(prefix) - 8
    value = "x" * pad + " ghp_" + "A" * 40
    (tmp_path / "package.json").write_text(json.dumps({"engines": {"node": value}}), "utf-8")
    info = extract_project_runtime_info(tmp_path)
    assert "ghp_" not in info
    assert "AAAA" not in info
