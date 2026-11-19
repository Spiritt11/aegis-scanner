"""Run the bundled Semgrep rules against their annotated test targets (`semgrep --test`)."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.integration

ROOT = Path(__file__).resolve().parents[2]


RULES = ROOT / "rules" / "python-security.yml"
TARGETS = ROOT / "tests" / "fixtures" / "rules"


def _semgrep() -> str:
    exe = shutil.which("semgrep")
    if exe is None:
        pytest.skip("semgrep is not installed")
    return exe


@pytest.mark.parametrize("target", ["python-security.py", "django/settings.py"])
def test_bundled_rules_match_annotated_targets(target: str) -> None:
    proc = subprocess.run(
        [_semgrep(), "--test", "--config", str(RULES), str(TARGETS / target)],
        shell=False,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "All tests passed" in proc.stdout + proc.stderr


def test_django_settings_rules_only_apply_to_settings_modules(tmp_path: Path) -> None:
    # `semgrep --test` ignores `paths:` filters, so check them with a real scan made the way the
    # scan pipeline makes it (absolute target paths + scan root).
    from aegis.detection.semgrep import SemgrepRunner

    _semgrep()
    body = 'SECRET_KEY = "literal-value"\nDEBUG = True\n'
    (tmp_path / "settings.py").write_text(body, encoding="utf-8")
    (tmp_path / "config.py").write_text(body, encoding="utf-8")
    pkg = tmp_path / "settings"
    pkg.mkdir()
    (pkg / "prod.py").write_text(body, encoding="utf-8")
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "python-security.yml").write_text(RULES.read_text(encoding="utf-8"), encoding="utf-8")

    out = SemgrepRunner(allow_network=False).scan(
        [tmp_path / "settings.py", tmp_path / "config.py", pkg / "prod.py"],
        rules_dir=rules,
        root=tmp_path,
    )
    hits = {
        (Path(r["path"]).as_posix(), r["check_id"].rsplit(".", 1)[-1])
        for r in out["results"]
        if ".django." in r["check_id"]
    }
    assert hits == {
        ("settings.py", "hardcoded-secret-key"),
        ("settings.py", "debug-enabled"),
        ("settings/prod.py", "hardcoded-secret-key"),
        ("settings/prod.py", "debug-enabled"),
    }


def test_bundled_rules_pass_semgrep_validate() -> None:
    # `aegis rules validate --strict` failed on main: Semgrep's validator rejects YAML aliases
    # (`*anchor`) that its scanner accepts, and no check ran `--validate` (2026-11-19).
    exe = shutil.which("semgrep")
    if exe is None:
        pytest.skip("semgrep is not installed")
    proc = subprocess.run(
        [exe, "scan", "--validate", "--config", str(ROOT / "rules" / "python-security.yml")],
        shell=False,
        capture_output=True,
        text=True,
        timeout=300,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_source_compiles_without_warnings() -> None:
    # An invalid escape (`"\s"`) in a docstring is a SyntaxWarning today and a SyntaxError in a
    # future Python; .pyc caches hide it, so compile every module from source.
    import warnings

    for path in sorted((ROOT / "src").rglob("*.py")):
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            compile(path.read_text(encoding="utf-8"), str(path), "exec")
