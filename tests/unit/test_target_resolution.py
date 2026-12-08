"""Explicit scan targets must not vanish silently (bug class 1: silent empty success)."""

from __future__ import annotations

from pathlib import Path

import pytest

from aegis.detection.runner import resolve_targets

pytestmark = pytest.mark.unit

NO_FILES = "Hiçbir dosya taranmadı"


def _write(root: Path, rel: str, text: str = "x = 1\n") -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


@pytest.mark.parametrize(
    ("target", "options", "reason"),
    [
        ("README.md", {}, "desteklenmeyen dosya türü ('.md')"),
        ("Makefile", {}, "desteklenmeyen dosya türü (uzantısız)"),
        ("build/x.py", {"exclude_vendor": True}, "hariç tutma kalıbıyla eşleşti ('build')"),
        ("legacy/l.py", {"exclude": ["legacy"]}, "hariç tutma kalıbıyla eşleşti ('legacy')"),
        ("src/a.py", {"languages": ["javascript"]}, "desteklenmeyen dosya türü ('.py')"),
    ],
)
def test_explicit_file_dropped_by_a_filter_is_reported(
    tmp_path: Path, target: str, options: dict[str, object], reason: str
) -> None:
    _write(tmp_path, target)

    res = resolve_targets([target], workspace_root=tmp_path, **options)  # type: ignore[arg-type]

    assert res.files == []
    assert any(w.startswith(f"{target}: ") and reason in w for w in res.warnings), res.warnings
    assert any(NO_FILES in w for w in res.warnings), res.warnings


def test_explicit_file_filtered_by_a_user_pattern_names_the_pattern(tmp_path: Path) -> None:
    _write(tmp_path, "gen/api.py")

    res = resolve_targets(["gen/api.py"], workspace_root=tmp_path, exclude=["gen/*.py"])

    assert any("'gen/*.py'" in w and "gen/api.py" in w for w in res.warnings), res.warnings


def test_only_the_dropped_explicit_file_is_reported_when_others_remain(tmp_path: Path) -> None:
    _write(tmp_path, "src/a.py")
    _write(tmp_path, "README.md")

    res = resolve_targets(["src/a.py", "README.md"], workspace_root=tmp_path)

    assert [f.name for f in res.files] == ["a.py"]
    assert len(res.warnings) == 1
    assert res.warnings[0].startswith("README.md: ")  # no "nothing scanned" warning here


def test_files_dropped_inside_a_directory_target_stay_quiet(tmp_path: Path) -> None:
    _write(tmp_path, "src/a.py")
    _write(tmp_path, "src/notes.md")
    _write(tmp_path, "src/build/gen.py")
    _write(tmp_path, "src/legacy/old.py")

    res = resolve_targets(["src"], workspace_root=tmp_path, exclude=["legacy"], exclude_vendor=True)

    assert [f.name for f in res.files] == ["a.py"]
    assert res.warnings == []


def test_directory_target_with_nothing_scannable_gives_one_summary_warning(
    tmp_path: Path,
) -> None:
    _write(tmp_path, "docs/guide.md")
    _write(tmp_path, "docs/more.txt")

    res = resolve_targets(["docs"], workspace_root=tmp_path)

    assert res.files == []
    assert len(res.warnings) == 1
    assert NO_FILES in res.warnings[0]


def test_no_targets_given_means_no_summary_warning(tmp_path: Path) -> None:
    res = resolve_targets([], workspace_root=tmp_path)

    assert res.files == []
    assert res.warnings == []


def test_explicit_test_file_is_still_scanned_without_warnings(tmp_path: Path) -> None:
    _write(tmp_path, "tests/test_app.py")

    res = resolve_targets(["tests/test_app.py"], workspace_root=tmp_path, exclude_tests=True)

    assert [f.name for f in res.files] == ["test_app.py"]
    assert res.warnings == []


def test_oversized_explicit_file_keeps_its_size_warning(tmp_path: Path) -> None:
    _write(tmp_path, "big.py", "x = 1\n" * 1000)

    res = resolve_targets(["big.py"], workspace_root=tmp_path, max_file_size_kb=1)

    assert res.files == []
    assert any("1 KB sınırını aştı" in w for w in res.warnings), res.warnings
    assert any(NO_FILES in w for w in res.warnings), res.warnings


def test_warning_order_does_not_depend_on_target_order(tmp_path: Path) -> None:
    for name in ("b.md", "a.md", "c.txt"):
        _write(tmp_path, name)

    forward = resolve_targets(["b.md", "a.md", "c.txt"], workspace_root=tmp_path)
    backward = resolve_targets(["c.txt", "a.md", "b.md"], workspace_root=tmp_path)

    assert forward.warnings == backward.warnings
    assert [w.split(":")[0] for w in forward.warnings[:3]] == ["a.md", "b.md", "c.txt"]
