"""`--changed-only` / `--baseline` against a real git repository.

Mock-based tests cannot see what git really prints: with the default `core.quotepath` it writes
non-ASCII names as quoted octal escapes, and `git diff HEAD` never lists untracked files. Both made
`--changed-only` skip files without saying so.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from aegis.detection.runner import _git_changed_files, resolve_targets
from aegis.domain.errors import TargetError

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed"),
]


def _git(repo: Path, *args: str) -> None:
    subprocess.run(  # noqa: S603
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.email=test@example.invalid",
            "-c",
            "user.name=test",
            "-c",
            "commit.gpgsign=false",
            *args,
        ],
        shell=False,
        check=True,
        capture_output=True,
        env={**os.environ, "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"},
    )


def _write(repo: Path, name: str, text: str) -> Path:
    path = repo / name
    path.write_text(text, encoding="utf-8")
    return path


def _commit_all(repo: Path, message: str) -> None:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "-m", message)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Repository with a `base` tag; `ürün.py`, `ok.py`, `stable.py` and a `.gitignore`."""
    root = tmp_path / "repo"
    root.mkdir()
    _git(root, "init", "-q")
    for name in ("ürün.py", "ok.py", "stable.py"):
        _write(root, name, "x = 1\n")
    _write(root, ".gitignore", "ignored.py\n")
    _commit_all(root, "initial")
    _git(root, "tag", "base")
    return root


def _resolved(repo: Path, *names: str) -> set[Path]:
    return {(repo / name).resolve() for name in names}


def test_changed_only_lists_non_ascii_names_and_untracked_files(repo: Path) -> None:
    _write(repo, "ürün.py", "x = 2\n")  # modified, non-ASCII name (git quotes it by default)
    _write(repo, "ok.py", "x = 2\n")  # modified
    _write(repo, "yeni.py", "x = 3\n")  # untracked, not in `git diff HEAD`
    _write(repo, "ignored.py", "x = 4\n")  # untracked but ignored

    assert _git_changed_files(repo, None) == _resolved(repo, "ürün.py", "ok.py", "yeni.py")


def test_changed_only_scan_targets_include_every_changed_file(repo: Path) -> None:
    _write(repo, "ürün.py", "x = 2\n")
    _write(repo, "ok.py", "x = 2\n")
    _write(repo, "yeni.py", "x = 3\n")

    res = resolve_targets(["."], workspace_root=repo, changed_only=True)

    assert res.files == sorted(_resolved(repo, "ürün.py", "ok.py", "yeni.py"))
    assert res.warnings == []


def test_explicit_unchanged_file_with_changed_only_is_reported(repo: Path) -> None:
    _write(repo, "ok.py", "x = 2\n")

    res = resolve_targets(["stable.py"], workspace_root=repo, changed_only=True)

    assert res.files == []
    assert any(w.startswith("stable.py: git diff'te değişmemiş") for w in res.warnings)
    assert any("Hiçbir dosya taranmadı" in w for w in res.warnings)


def test_staged_new_file_is_listed(repo: Path) -> None:
    _write(repo, "staged.py", "x = 5\n")
    _git(repo, "add", "staged.py")

    assert _git_changed_files(repo, None) == _resolved(repo, "staged.py")


def test_baseline_lists_non_ascii_names_committed_since_the_base(repo: Path) -> None:
    _write(repo, "ürün.py", "x = 2\n")
    _write(repo, "neu.py", "x = 3\n")
    _commit_all(repo, "feature")
    # The baseline diff is `<base>...HEAD`: committed changes only, working tree noise is out.
    _write(repo, "yeni.py", "x = 4\n")

    assert _git_changed_files(repo, "base") == _resolved(repo, "ürün.py", "neu.py")


def test_changed_files_keep_names_that_are_not_valid_utf8(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    name = os.fsdecode(b"bad\xffname.py")
    try:
        _write(root, name, "x = 1\n")
    except OSError:
        pytest.skip("filesystem rejects non-UTF-8 file names")
    _git(root, "init", "-q")
    _commit_all(root, "initial")
    _write(root, name, "x = 2\n")

    assert _git_changed_files(root, None) == {(root / name).resolve()}


@pytest.mark.parametrize("baseline", ["--output=pwned.txt", "-p", "", "   "])
def test_baseline_that_looks_like_an_option_or_is_empty_is_rejected(
    repo: Path, baseline: str
) -> None:
    # `--output=<file>` would make git write the diff to a file in the scanned repository.
    with pytest.raises(TargetError, match="Geçersiz git baseline"):
        _git_changed_files(repo, baseline)

    assert not list(repo.glob("pwned.txt*"))


def test_baseline_that_cannot_be_resolved_still_fails_loudly(repo: Path) -> None:
    with pytest.raises(TargetError, match="no-such-ref"):
        _git_changed_files(repo, "no-such-ref")


def _fake_git(monkeypatch: pytest.MonkeyPatch, stdout: bytes) -> list[list[str]]:
    calls: list[list[str]] = []
    monkeypatch.setattr("shutil.which", lambda _: "/usr/bin/git")

    def _run(args: list[str], **kwargs: Any) -> subprocess.CompletedProcess[bytes]:
        calls.append(args)
        assert kwargs.get("shell") is False
        return subprocess.CompletedProcess(args, 0, stdout=stdout, stderr=b"")

    monkeypatch.setattr("subprocess.run", _run)
    return calls


def test_head_mode_runs_diff_and_ls_files_with_nul_separated_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _fake_git(monkeypatch, b"a b.py\0line\nbreak.py\0")

    changed = _git_changed_files(tmp_path, None)

    assert changed == _resolved(tmp_path, "a b.py", "line\nbreak.py")  # no stripping or splitting
    assert [c[3] for c in calls] == ["diff", "ls-files"]
    assert all("-z" in c for c in calls)
    assert "--others" in calls[1] and "--exclude-standard" in calls[1]


def test_baseline_mode_does_not_list_untracked_files(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls = _fake_git(monkeypatch, b"a.py\0")

    assert _git_changed_files(tmp_path, "origin/main") == _resolved(tmp_path, "a.py")
    assert len(calls) == 1
    assert "-z" in calls[0]
    assert calls[0][-1] == "origin/main...HEAD"
