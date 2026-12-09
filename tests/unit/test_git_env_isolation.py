"""The suite must not touch the repository it runs in when git exports `GIT_DIR` (pre-push hook).

`GIT_DIR` beats `git -C <dir>`, so a real-git test that ran with it inherited would init, commit
and tag inside the developer's own repository. The autouse fixture in `tests/conftest.py` scrubs
every `GIT_*` variable; this test proves it by running the real-git module with `GIT_DIR` pointing
at a decoy repository and checking that the decoy stays empty.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytestmark = [
    pytest.mark.unit,
    pytest.mark.skipif(shutil.which("git") is None, reason="git is not installed"),
]

_REPO_ROOT = Path(__file__).resolve().parents[2]
_REAL_GIT_MODULE = "tests/unit/test_changed_only_filter.py"


def _decoy_commit_count(decoy: Path) -> int:
    proc = subprocess.run(  # noqa: S603
        ["git", f"--git-dir={decoy}", "rev-list", "--all", "--count"],  # noqa: S607
        shell=False,
        check=True,
        capture_output=True,
        text=True,
    )
    return int(proc.stdout.strip())


def test_real_git_tests_ignore_an_inherited_git_dir(tmp_path: Path) -> None:
    decoy = tmp_path / "decoy.git"
    subprocess.run(  # noqa: S603
        ["git", "init", "--bare", "-q", str(decoy)],  # noqa: S607
        shell=False,
        check=True,
        capture_output=True,
    )
    # The inner run must not join this run's coverage collection (pytest-cov exports `COV_CORE_*`).
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "COV_CORE_"))}
    env["GIT_DIR"] = str(decoy)

    proc = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", _REAL_GIT_MODULE],
        shell=False,
        cwd=_REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )

    assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
    assert " passed" in proc.stdout
    assert _decoy_commit_count(decoy) == 0
