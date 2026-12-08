"""Shared pytest fixtures."""

from __future__ import annotations

import os
import sys
import types
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _scrub_inherited_git_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    """Remove every inherited `GIT_*` variable before a test runs.

    Git exports `GIT_DIR` (and friends) to hooks, so the suite run by `scripts/hooks/pre-push`
    inherits it. `GIT_DIR` overrides `git -C <dir>`: a test that builds a throwaway repository would
    then init, commit and tag in the *real* one (branch moved, `core.bare` flipped, stray tag).
    `compute_repo_id` and `--changed-only` also run git against test directories. One definition for
    the whole suite; production code keeps git's normal semantics.
    """
    for name in [key for key in os.environ if key.startswith("GIT_")]:
        monkeypatch.delenv(name)


@pytest.fixture
def chromadb_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand-in for the optional `store` extra (ChromaDB) being importable.

    `DecisionStore.rebuild_from_audit` checks that ChromaDB can be imported before it deletes the
    old index; tests that inject a fake collection need that check to pass without the extra.
    """
    monkeypatch.setitem(sys.modules, "chromadb", types.ModuleType("chromadb"))


@pytest.fixture
def isolated_config_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Run in an empty directory with no `AEGIS_*` variables and no global `.env`.

    `load_config` reads `./aegis.toml`, `./.env`, `~/.config/aegis/.env` and the process
    environment; this keeps a developer's own setup out of config tests. Returns the directory.
    """
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("aegis.config._global_dotenv_path", lambda: tmp_path / "missing-global.env")
    for name in [key for key in os.environ if key.startswith("AEGIS_")]:
        monkeypatch.delenv(name)
    return tmp_path
