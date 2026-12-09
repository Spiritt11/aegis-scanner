"""`python -m aegis` and `python -m aegis.cli` start the same CLI as the `aegis` script."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

import aegis

pytestmark = pytest.mark.unit

# Parent of the imported `aegis` package: the subprocess must run the code under test, whether
# or not an (editable) install of the project exists in the interpreter.
_SOURCE_ROOT = Path(aegis.__file__).resolve().parents[1]


def _run_module(module: str, *args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "NO_COLOR": "1", "TERM": "dumb"}
    env["PYTHONPATH"] = os.pathsep.join(
        [str(_SOURCE_ROOT), *filter(None, [os.environ.get("PYTHONPATH")])]
    )
    return subprocess.run(
        [sys.executable, "-m", module, *args],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        shell=False,
        check=False,
    )


@pytest.mark.parametrize("module", ["aegis", "aegis.cli"])
def test_python_dash_m_shows_the_command_list(module: str, tmp_path: Path) -> None:
    proc = _run_module(module, "--help", cwd=tmp_path)

    assert proc.returncode == 0, proc.stderr
    for command in ("scan", "triage", "rules", "index", "audit", "config", "version"):
        assert command in proc.stdout, proc.stdout


@pytest.mark.parametrize("module", ["aegis", "aegis.cli"])
def test_python_dash_m_runs_a_command_and_returns_its_exit_code(
    module: str, tmp_path: Path
) -> None:
    # `config validate --config <missing>` is a ConfigError: exit 2, message on stderr only.
    proc = _run_module(module, "config", "validate", "--config", "missing.toml", cwd=tmp_path)

    assert proc.returncode == 2, proc.stderr
    assert proc.stderr.startswith("Hata: ")
    assert proc.stdout == ""
