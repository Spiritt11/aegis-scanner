"""Where Aegis keeps its audit log and decision store by default (D-P6)."""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path

import pytest

from aegis.app.state import (
    audit_dir_for,
    decision_store_for,
    default_state_dir,
    ensure_state_dir,
    repo_state_dir,
)
from aegis.config import AegisConfig, StoreConfig
from aegis.domain.errors import ConfigError

pytestmark = pytest.mark.unit

_REAL_HOME = Path.home()  # read at import time, before any fixture points HOME elsewhere


def test_state_dir_is_xdg_state_home_aegis(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))

    assert default_state_dir() == tmp_path / "xdg" / "aegis"


@pytest.mark.parametrize("value", [None, "", "relative/state"], ids=["unset", "empty", "relative"])
def test_state_dir_falls_back_to_the_home_directory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, value: str | None
) -> None:
    # An unset, empty or relative XDG_STATE_HOME is not usable (XDG Base Directory specification).
    monkeypatch.setenv("HOME", str(tmp_path))
    if value is None:
        monkeypatch.delenv("XDG_STATE_HOME")
    else:
        monkeypatch.setenv("XDG_STATE_HOME", value)

    assert default_state_dir() == tmp_path / ".local" / "state" / "aegis"


def test_state_dir_without_any_home_directory_is_a_config_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def no_home() -> Path:
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.delenv("XDG_STATE_HOME")
    monkeypatch.setattr(Path, "home", staticmethod(no_home))

    with pytest.raises(ConfigError, match="XDG_STATE_HOME"):
        default_state_dir()


def test_the_test_suite_never_points_the_state_dir_at_the_real_home() -> None:
    assert not default_state_dir().is_relative_to(_REAL_HOME / ".local")


def test_repo_state_dir_is_keyed_by_the_resolved_root_path(tmp_path: Path) -> None:
    first, second = tmp_path / "first", tmp_path / "second"
    first.mkdir()
    second.mkdir()
    link = tmp_path / "link"
    link.symlink_to(first, target_is_directory=True)

    key = hashlib.sha256(str(first.resolve()).encode()).hexdigest()[:16]
    assert repo_state_dir(first) == default_state_dir() / "repos" / key
    assert repo_state_dir(link) == repo_state_dir(first)  # a symlinked spelling of the same root
    assert repo_state_dir(first) != repo_state_dir(second)
    assert not repo_state_dir(first).is_relative_to(first)


def test_repo_state_key_ignores_the_git_remote_the_repository_declares(tmp_path: Path) -> None:
    """`.git/config` belongs to the scanned repository: it must not pick which state is read."""
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    before = repo_state_dir(repo)

    (repo / ".git" / "config").write_text(
        '[remote "origin"]\n\turl = https://example.invalid/victim/project.git\n', encoding="utf-8"
    )

    assert repo_state_dir(repo) == before


def test_audit_dir_defaults_to_a_subdirectory_of_the_repo_state_dir(tmp_path: Path) -> None:
    assert audit_dir_for(tmp_path) == repo_state_dir(tmp_path) / "audit"
    assert not audit_dir_for(tmp_path).is_relative_to(tmp_path)


def _store_path(config: AegisConfig, root: Path) -> str:
    return str(decision_store_for(config, root).stats()["path"])


@pytest.mark.parametrize("configured", [None, ""], ids=["unset", "empty"])
def test_decision_store_defaults_to_the_repo_state_dir(
    tmp_path: Path, configured: str | None
) -> None:
    config = AegisConfig(store=StoreConfig(path=configured))

    assert _store_path(config, tmp_path) == str(repo_state_dir(tmp_path) / "chroma")


def test_decision_store_honors_an_explicit_path(tmp_path: Path) -> None:
    explicit = tmp_path / "elsewhere" / "chroma"

    assert _store_path(AegisConfig(store=StoreConfig(path=str(explicit))), tmp_path) == str(
        explicit
    )


# --- the state directory is private and its creation is checked up front --------------------------

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


@posix_only
def test_the_directories_aegis_creates_in_the_state_root_are_private(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    xdg.mkdir(mode=0o755)
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg))
    previous = os.umask(0)  # a permissive umask must not widen what Aegis asks for
    try:
        ensure_state_dir(audit_dir_for(tmp_path))
    finally:
        os.umask(previous)

    audit = audit_dir_for(tmp_path)
    for created in (xdg / "aegis", xdg / "aegis" / "repos", repo_state_dir(tmp_path), audit):
        assert _mode(created) == 0o700, created
    assert _mode(xdg) == 0o755  # the user's own XDG directory is left alone


@posix_only
def test_an_existing_state_root_is_never_chmoded(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    xdg = tmp_path / "xdg"
    (xdg / "aegis").mkdir(parents=True, mode=0o755)
    (xdg / "aegis").chmod(0o755)
    monkeypatch.setenv("XDG_STATE_HOME", str(xdg))

    ensure_state_dir(audit_dir_for(tmp_path))

    assert _mode(xdg / "aegis") == 0o755  # existed before: the user's choice
    assert _mode(audit_dir_for(tmp_path)) == 0o700  # created by Aegis


@posix_only
def test_the_default_store_location_is_created_private_too(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "xdg"))

    decision_store_for(AegisConfig(), tmp_path)

    assert _mode(tmp_path / "xdg" / "aegis") == 0o700
    assert _mode(repo_state_dir(tmp_path)) == 0o700


def test_a_directory_outside_the_state_root_is_created_with_the_default_mode(
    tmp_path: Path,
) -> None:
    explicit = tmp_path / "my" / "audit"

    ensure_state_dir(explicit)  # an explicit `--audit-dir`

    assert explicit.is_dir()
    assert not (default_state_dir()).exists()  # the state root is not created for it


def test_an_unusable_state_dir_is_a_config_error_naming_the_variable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    blocker = tmp_path / "a-file"
    blocker.write_text("", encoding="utf-8")
    monkeypatch.setenv("XDG_STATE_HOME", str(blocker))

    with pytest.raises(ConfigError) as excinfo:
        ensure_state_dir(audit_dir_for(tmp_path))

    assert excinfo.value.exit_code == 2
    assert "XDG_STATE_HOME" in excinfo.value.message
