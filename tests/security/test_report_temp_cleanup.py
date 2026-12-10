"""A killed report write leaves a `.name.<hex>.tmp` file; the next write removes only that kind."""

from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

from aegis.app.report_output import (
    STALE_TEMP_FILE_AGE_SEC,
    ReportTarget,
    _temp_name,
    _temp_name_pattern,
)

pytestmark = pytest.mark.security

_TARGET = "aegis.json"
_HEX = "0123456789abcdef"  # 16 lowercase hex digits: the shape of a real temp suffix
_OLD = STALE_TEMP_FILE_AGE_SEC + 600  # a leftover from a run killed well over the threshold ago
_FRESH = STALE_TEMP_FILE_AGE_SEC - 600  # still inside the threshold: maybe another run's file


@pytest.fixture
def root(tmp_path: Path) -> Path:
    return tmp_path.resolve()


def _age(path: Path, seconds: float) -> None:
    """Set the modification time of `path` itself (not of a link target) to `seconds` ago."""
    then = time.time() - seconds
    os.utime(path, (then, then), follow_symlinks=False)


def _leftover(directory: Path, name: str, *, age: float = _OLD) -> Path:
    path = directory / name
    path.write_text("leftover", encoding="utf-8")
    _age(path, age)
    return path


def _write_report(root: Path, content: str = "new report") -> Path:
    ReportTarget(Path(_TARGET), root).write(content)
    return root / _TARGET


def test_the_temp_name_and_the_cleanup_pattern_stay_in_step() -> None:
    for name in (_TARGET, "report", "a.b.c", "weird [name] (1).md"):
        assert _temp_name_pattern(name).fullmatch(_temp_name(name))


def test_an_old_leftover_of_this_target_is_removed_after_a_successful_write(root: Path) -> None:
    leftover = _leftover(root, f".{_TARGET}.{_HEX}.tmp")

    report = _write_report(root)

    assert not leftover.exists()
    assert report.read_text(encoding="utf-8") == "new report"
    assert [p.name for p in root.iterdir()] == [_TARGET]


def test_every_old_leftover_goes_not_only_the_first(root: Path) -> None:
    leftovers = [
        _leftover(root, f".{_TARGET}.{_HEX[::-1]}.tmp"),
        _leftover(root, f".{_TARGET}.{_HEX}.tmp"),
    ]

    _write_report(root)

    assert not any(p.exists() for p in leftovers)


def test_a_leftover_younger_than_the_threshold_stays(root: Path) -> None:
    # Another aegis run may be writing the same report right now; its temp file is not garbage.
    in_use = _leftover(root, f".{_TARGET}.{_HEX}.tmp", age=_FRESH)

    _write_report(root)

    assert in_use.read_text(encoding="utf-8") == "leftover"


def test_a_leftover_written_by_a_concurrent_run_just_now_stays(root: Path) -> None:
    just_now = _leftover(root, f".{_TARGET}.{_HEX}.tmp", age=0)

    _write_report(root)

    assert just_now.exists()


@pytest.mark.parametrize(
    "name",
    [
        pytest.param(f".other.json.{_HEX}.tmp", id="another-target"),
        pytest.param(f".aegis.md.{_HEX}.tmp", id="same-stem-other-suffix"),
        pytest.param(f".aegis.json.json.{_HEX}.tmp", id="longer-target-name"),
        pytest.param(f".aegisXjson.{_HEX}.tmp", id="dot-in-the-name-is-literal"),
        pytest.param(f".{_TARGET}.{_HEX[:15]}.tmp", id="15-hex-digits"),
        pytest.param(f".{_TARGET}.{_HEX}0.tmp", id="17-hex-digits"),
        pytest.param(f".{_TARGET}.{_HEX.upper()}.tmp", id="uppercase-hex"),
        pytest.param(f".{_TARGET}.{_HEX[:-1]}g.tmp", id="non-hex-digit"),
        pytest.param(f".{_TARGET}.{_HEX}", id="no-tmp-suffix"),
        pytest.param(f".{_TARGET}.{_HEX}.TMP", id="uppercase-suffix"),
        pytest.param(f".{_TARGET}.{_HEX}.tmp.bak", id="text-after-tmp"),
        pytest.param(f".{_TARGET}.{_HEX}.tmp\n", id="trailing-newline"),
        pytest.param(f"{_TARGET}.{_HEX}.tmp", id="no-leading-dot"),
        pytest.param(f"x.{_TARGET}.{_HEX}.tmp", id="text-before-the-dot"),
        pytest.param(f".{_TARGET}..tmp", id="empty-token"),
        pytest.param("notes.txt", id="unrelated-file"),
        pytest.param(_TARGET + ".old", id="backup-of-the-report"),
    ],
)
def test_names_that_merely_look_similar_are_never_touched(root: Path, name: str) -> None:
    lookalike = _leftover(root, name)

    report = _write_report(root)

    assert lookalike.read_text(encoding="utf-8") == "leftover"
    assert report.read_text(encoding="utf-8") == "new report"


def test_a_directory_with_a_temp_name_is_left_alone(root: Path) -> None:
    directory = root / f".{_TARGET}.{_HEX}.tmp"
    directory.mkdir()
    (directory / "keep.txt").write_text("keep", encoding="utf-8")
    _age(directory, _OLD)

    _write_report(root)

    assert (directory / "keep.txt").read_text(encoding="utf-8") == "keep"


def test_the_cleanup_does_not_recurse_into_subdirectories(root: Path) -> None:
    nested = root / "sub"
    nested.mkdir()
    leftover = _leftover(nested, f".{_TARGET}.{_HEX}.tmp")

    _write_report(root)

    assert leftover.exists()


def test_only_the_directory_of_the_report_is_cleaned(root: Path) -> None:
    (root / "reports").mkdir()
    beside_report = _leftover(root / "reports", f".{_TARGET}.{_HEX}.tmp")
    elsewhere = _leftover(root, f".{_TARGET}.{_HEX}.tmp")

    ReportTarget(Path("reports") / _TARGET, root).write("new report")

    assert not beside_report.exists()
    assert elsewhere.exists()


def test_a_planted_symlink_with_a_temp_name_and_its_target_survive(
    root: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    # The scanned repository can plant anything under the temp name; a link must never be followed
    # (the file behind it is not ours) and is not ours to delete either.
    outside = tmp_path_factory.mktemp("outside")
    victim = outside / "precious.txt"
    victim.write_text("precious", encoding="utf-8")
    _age(victim, _OLD)
    link = root / f".{_TARGET}.{_HEX}.tmp"
    link.symlink_to(victim)
    _age(link, _OLD)

    _write_report(root)

    assert link.is_symlink()
    assert os.readlink(link) == str(victim)
    assert victim.read_text(encoding="utf-8") == "precious"


def test_a_planted_symlink_to_a_directory_outside_the_root_is_not_followed(
    root: Path, tmp_path_factory: pytest.TempPathFactory
) -> None:
    outside = tmp_path_factory.mktemp("outside-dir")
    (outside / "inside.txt").write_text("precious", encoding="utf-8")
    link = root / f".{_TARGET}.{_HEX}.tmp"
    link.symlink_to(outside, target_is_directory=True)
    _age(link, _OLD)

    _write_report(root)

    assert link.is_symlink()
    assert (outside / "inside.txt").read_text(encoding="utf-8") == "precious"


def test_a_dangling_symlink_with_a_temp_name_is_left_alone(root: Path) -> None:
    link = root / f".{_TARGET}.{_HEX}.tmp"
    link.symlink_to(root / "does-not-exist")
    _age(link, _OLD)

    _write_report(root)

    assert link.is_symlink()


def test_a_fifo_with_a_temp_name_is_left_alone(root: Path) -> None:
    fifo = root / f".{_TARGET}.{_HEX}.tmp"
    os.mkfifo(fifo)
    _age(fifo, _OLD)

    _write_report(root)

    assert fifo.exists()


def test_a_failed_write_cleans_nothing(root: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    leftover = _leftover(root, f".{_TARGET}.{_HEX}.tmp")

    def failing_replace(src: object, dst: object) -> None:
        raise OSError("disk on fire")

    monkeypatch.setattr("aegis.app.report_output.os.replace", failing_replace)

    with pytest.raises(OSError, match="disk on fire"):
        _write_report(root)

    assert leftover.exists()  # the cleanup runs only after a successful rename


def test_a_cleanup_that_cannot_list_the_directory_does_not_fail_the_write(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    leftover = _leftover(root, f".{_TARGET}.{_HEX}.tmp")
    real_scandir = os.scandir

    def scandir_refused(path: str | os.PathLike[str] = ".") -> object:
        if Path(path) == root:
            raise PermissionError("not listable")
        return real_scandir(path)

    monkeypatch.setattr("aegis.app.report_output.os.scandir", scandir_refused)

    report = _write_report(root)

    assert report.read_text(encoding="utf-8") == "new report"
    assert leftover.exists()


def test_a_leftover_that_cannot_be_inspected_does_not_fail_the_write(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    leftover = _leftover(root, f".{_TARGET}.{_HEX}.tmp")
    real_lstat = os.lstat

    def lstat_refused(path: str | os.PathLike[str], **kwargs: object) -> os.stat_result:
        if Path(path) == leftover:
            raise PermissionError("no access")
        return real_lstat(path)

    monkeypatch.setattr("aegis.app.report_output.os.lstat", lstat_refused)

    report = _write_report(root)

    assert report.read_text(encoding="utf-8") == "new report"
    assert leftover.exists()


@pytest.mark.parametrize("stuck_is_created_first", [True, False])
def test_a_leftover_that_cannot_be_deleted_neither_fails_the_write_nor_spares_the_others(
    root: Path, monkeypatch: pytest.MonkeyPatch, stuck_is_created_first: bool
) -> None:
    # Directory listing order follows creation order on common filesystems, so both orders are
    # tried: whichever the cleanup meets first, the other leftover must still be removed.
    stuck_name = f".{_TARGET}.{_HEX}.tmp"
    removable_name = f".{_TARGET}.{_HEX[::-1]}.tmp"
    names = [stuck_name, removable_name] if stuck_is_created_first else [removable_name, stuck_name]
    for name in names:
        _leftover(root, name)
    stuck, removable = root / stuck_name, root / removable_name
    real_unlink = os.unlink

    def unlink_refused(path: str | os.PathLike[str], **kwargs: object) -> None:
        if Path(path) == stuck:
            raise PermissionError("read-only directory entry")
        real_unlink(path)

    monkeypatch.setattr("aegis.app.report_output.os.unlink", unlink_refused)

    report = _write_report(root)

    assert report.read_text(encoding="utf-8") == "new report"
    assert stuck.exists()
    assert not removable.exists()


def test_the_report_itself_and_unrelated_files_are_never_deleted(root: Path) -> None:
    (root / _TARGET).write_text("old report", encoding="utf-8")
    _age(root / _TARGET, _OLD)
    other = _leftover(root, "other-report.json")

    report = _write_report(root)

    assert report.read_text(encoding="utf-8") == "new report"
    assert other.exists()
