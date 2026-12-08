"""Shared pytest fixtures."""

from __future__ import annotations

import os
import sys
import types
from pathlib import Path

import pytest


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
