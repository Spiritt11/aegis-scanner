"""Run the bundled Semgrep rules against their annotated test targets (`semgrep --test`)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[2]


def test_bundled_rules_match_annotated_targets() -> None:
    exe = shutil.which("semgrep")
    if exe is None:
        pytest.skip("semgrep is not installed")
    proc = subprocess.run(
        [
            exe,
            "--test",
            "--config",
            str(ROOT / "rules" / "python-security.yml"),
            str(ROOT / "tests" / "fixtures" / "rules" / "python-security.py"),
        ],
        shell=False,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "All tests passed" in proc.stdout + proc.stderr
