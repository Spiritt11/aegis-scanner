"""Tests for scripts/kappa.py (annotator agreement on the AI-generated corpus)."""

from __future__ import annotations

import runpy
from pathlib import Path
from typing import Any

import pytest

_SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "kappa.py"


@pytest.fixture(scope="module")
def kappa() -> dict[str, Any]:
    return runpy.run_path(str(_SCRIPT), run_name="kappa_script")


def _write(path: Path, text: str) -> Path:
    path.write_text(text, encoding="utf-8")
    return path


def _corpus(tmp_path: Path, labels_a: str, labels_b: str) -> list[str]:
    manifest = _write(
        tmp_path / "manifest.csv",
        "file,language,family,prompt_id,model,interface,date,note\n"
        "ai_001.py,python,WEB,A1,m1,web,2026-12-26,\n"
        "ai_002.py,python,WEB,A1,m2,web,2026-12-26,\n",
    )
    a = _write(tmp_path / "a.csv", "file,category,lines,note\n" + labels_a)
    b = _write(tmp_path / "b.csv", "file,category,lines,note\n" + labels_b)
    return [str(manifest), str(a), str(b)]


def test_known_kappa_value(kappa: dict[str, Any]) -> None:
    # po = 0.75, pe = 0.5*0.25 + 0.5*0.75 = 0.5  ->  kappa = 0.5
    agr = kappa["cohen_kappa"]([True, True, False, False], [True, False, False, False])
    assert agr.kappa == pytest.approx(0.5)
    assert (agr.both, agr.only_a, agr.only_b) == (1, 1, 0)
    assert agr.observed == pytest.approx(0.75)


def test_perfect_and_chance_level_agreement(kappa: dict[str, Any]) -> None:
    assert kappa["cohen_kappa"]([True, False], [True, False]).kappa == pytest.approx(1.0)
    # Opposite decisions on balanced data: kappa = -1.
    assert kappa["cohen_kappa"]([True, False], [False, True]).kappa == pytest.approx(-1.0)


def test_kappa_undefined_when_everyone_says_absent(kappa: dict[str, Any]) -> None:
    agr = kappa["cohen_kappa"]([False, False], [False, False])
    assert agr.kappa is None
    assert agr.observed == pytest.approx(1.0)


def test_unequal_lists_are_rejected(kappa: dict[str, Any]) -> None:
    with pytest.raises(ValueError):
        kappa["cohen_kappa"]([True], [True, False])


def test_report_lists_disagreements(
    kappa: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    args = _corpus(
        tmp_path,
        "ai_001.py,SQL_INJECTION,12,\nai_002.py,silent_exception,30,\n",
        "ai_001.py,SQL_INJECTION,12-13,\n",
    )
    out_file = tmp_path / "kappa.md"
    assert kappa["main"]([*args, "--output", str(out_file)]) == 0
    out = capsys.readouterr().out
    assert "Genel kappa" in out
    assert "`ai_002.py` — `SILENT_EXCEPTION` (yalnız A)" in out  # category is case-insensitive
    assert "| `SQL_INJECTION` | 1 | 0 | 0 |" in out
    assert out_file.read_text(encoding="utf-8") == out


@pytest.mark.parametrize(
    ("labels", "message"),
    [
        ("ai_999.py,SQL_INJECTION,1,\n", "manifest'te olmayan dosya"),
        ("ai_001.py,NOT_A_CATEGORY,1,\n", "bilinmeyen kategori"),
    ],
)
def test_invalid_labels_fail_loudly(
    kappa: dict[str, Any],
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    labels: str,
    message: str,
) -> None:
    args = _corpus(tmp_path, labels, "")
    assert kappa["main"](args) == 2
    assert message in capsys.readouterr().err


def test_empty_or_duplicate_manifest_is_rejected(
    kappa: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    labels = _write(tmp_path / "l.csv", "file,category,lines,note\n")
    empty = _write(tmp_path / "empty.csv", "file,language\n")
    assert kappa["main"]([str(empty), str(labels), str(labels)]) == 2
    assert "manifest boş" in capsys.readouterr().err
    dup = _write(tmp_path / "dup.csv", "file\nai_001.py\nai_001.py\n")
    assert kappa["main"]([str(dup), str(labels), str(labels)]) == 2
    assert "birden fazla" in capsys.readouterr().err


def test_missing_label_column_is_rejected(
    kappa: dict[str, Any], tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest = _write(tmp_path / "m.csv", "file\nai_001.py\n")
    bad = _write(tmp_path / "bad.csv", "file,lines\nai_001.py,3\n")
    assert kappa["main"]([str(manifest), str(bad), str(bad)]) == 2
    assert "eksik sütun" in capsys.readouterr().err
