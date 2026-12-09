"""Where Aegis keeps its audit log and decision store by default (D-P6)."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from aegis.app.state import audit_dir_for, decision_store_for, default_state_dir, repo_state_dir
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
