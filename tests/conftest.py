"""Shared pytest fixtures."""

from __future__ import annotations

import sys
import types

import pytest


@pytest.fixture
def chromadb_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand-in for the optional `store` extra (ChromaDB) being importable.

    `DecisionStore.rebuild_from_audit` checks that ChromaDB can be imported before it deletes the
    old index; tests that inject a fake collection need that check to pass without the extra.
    """
    monkeypatch.setitem(sys.modules, "chromadb", types.ModuleType("chromadb"))
