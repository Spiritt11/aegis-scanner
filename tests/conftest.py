"""Shared pytest fixtures."""

from __future__ import annotations

import math
import os
import sys
import time
import types
from collections.abc import Callable
from pathlib import Path
from typing import TypeVar

import pytest

_T = TypeVar("_T")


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


@pytest.fixture(autouse=True)
def isolated_user_home(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """Point `HOME` and `XDG_STATE_HOME` at an empty directory, so no test touches the real ones.

    Aegis keeps the audit log and the ChromaDB store under `$XDG_STATE_HOME/aegis` (D-P6), and a
    test that runs a scan, `triage` or an `index` / `audit` command without naming those
    directories would otherwise write into the developer's own `~/.local/state`. The directory is a
    sibling of `tmp_path`, never inside a scanned test repository. Returns the fake home.
    """
    home = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_STATE_HOME", str(home / ".local" / "state"))
    return home


@pytest.fixture
def chromadb_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Stand-in for the optional `store` extra (ChromaDB) being importable.

    `DecisionStore.rebuild_from_audit` checks that ChromaDB can be imported before it touches
    the disk; tests that replace the ChromaDB client with a fake need that check to pass without
    the extra.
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


def _best_time(run: Callable[[_T], object], data: _T, repeats: int) -> float:
    best = math.inf
    for _ in range(repeats):
        started = time.perf_counter()
        run(data)
        best = min(best, time.perf_counter() - started)
    return best


@pytest.fixture
def assert_linear_time() -> Callable[..., None]:
    """Return a check that `run` scales linearly with the size of its input.

    Absolute wall-clock limits flake on a slow interpreter (Python 3.11's regex engine is several
    times slower than 3.15's) and say nothing about complexity. This times `run` on an input of
    size `base` and on one `factor` times larger (best of `repeats` each; building the input is not
    timed) and fails when the larger run costs more than `factor ** 1.5` times the smaller one plus
    `epsilon`: linear work grows by about `factor`, quadratic work by `factor ** 2`, and the limit
    sits between them (8x for the default factor 4, against 4x and 16x).
    """

    def check(
        make_input: Callable[[int], _T],
        run: Callable[[_T], object],
        *,
        base: int,
        factor: int = 4,
        epsilon: float = 0.05,
        repeats: int = 2,
    ) -> None:
        small = _best_time(run, make_input(base), repeats)
        large = _best_time(run, make_input(base * factor), repeats)
        limit = factor**1.5 * small + epsilon
        assert large <= limit, (
            f"not linear: {small:.3f}s at size {base}, {large:.3f}s at size {base * factor} "
            f"(limit {limit:.3f}s; linear is about {factor}x, quadratic {factor**2}x)"
        )

    return check
