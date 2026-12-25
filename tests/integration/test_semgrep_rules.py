"""Run the bundled Semgrep rules against their annotated test targets (`semgrep --test`)."""

from __future__ import annotations

import json
import os
import shutil
import socket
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


def _semgrep_env() -> dict[str, str]:
    return {
        **os.environ,
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "SEMGREP_SEND_METRICS": "off",
    }


@pytest.mark.parametrize("target", ["python-security.py", "django/settings.py"])
def test_bundled_rules_match_annotated_targets(target: str) -> None:
    proc = subprocess.run(
        [_semgrep(), "--test", "--config", str(RULES), str(TARGETS / target)],
        shell=False,
        capture_output=True,
        text=True,
        timeout=300,
        env=_semgrep_env(),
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
    in_ci = os.environ.get("CI", "").strip().lower() in {"1", "true", "yes"}
    if not in_ci:
        try:
            socket.getaddrinfo("semgrep.dev", 443)
        except OSError:
            pytest.skip(
                "semgrep --validate requires network access to semgrep.dev (offline environment)"
            )
    proc = subprocess.run(
        [exe, "scan", "--validate", "--config", str(ROOT / "rules" / "python-security.yml")],
        shell=False,
        capture_output=True,
        text=True,
        timeout=300,
        env=_semgrep_env(),
        check=False,
    )
    output = proc.stdout + proc.stderr
    if (
        not in_ci
        and proc.returncode != 0
        and "semgrep.dev" in output
        and ("ConnectionError" in output or "NameResolutionError" in output)
    ):
        pytest.skip(
            "semgrep --validate requires network access to semgrep.dev (offline environment)"
        )
    assert proc.returncode == 0, output


def test_source_compiles_without_warnings() -> None:
    # An invalid escape (`"\s"`) in a docstring is a SyntaxWarning today and a SyntaxError in a
    # future Python; .pyc caches hide it, so compile every module from source.
    import warnings

    for path in sorted((ROOT / "src").rglob("*.py")):
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            compile(path.read_text(encoding="utf-8"), str(path), "exec")


_FLAGGED_LINE_RULES = (
    "aegis.python.security.hardcoded-tmp-path",
    "aegis.python.security.weak-random-token",
    "aegis.python.flask.insecure-set-cookie",
    "aegis.python.aiohttp.debug-enabled",
    "aegis.python.aiohttp.jinja2-autoescape-disabled",
    "aegis.python.aiohttp.session-cookie-not-httponly",
    "aegis.python.django.hardcoded-secret-key",
    "aegis.python.django.debug-enabled",
)


def _rule_blocks() -> dict[str, str]:
    text = (ROOT / "rules" / "python-security.yml").read_text(encoding="utf-8")
    parts = text.split("\n  - id: ")[1:]
    return {p.split("\n", 1)[0].strip(): p for p in parts}


def test_flagged_line_rules_declare_their_exposure() -> None:
    blocks = _rule_blocks()
    for rule_id in _FLAGGED_LINE_RULES:
        assert "aegis_exposure: flagged-line" in blocks[rule_id], rule_id
    # Rules whose risk needs attacker input must not carry it.
    for rule_id in (
        "aegis.python.security.os-system-non-literal",
        "aegis.python.xml.external-entities-enabled",
        "aegis.python.security.unsigned-cookie-session",
        "aegis.python.flask.request-data-file-path",
        # Risk depends on how predictable the hashed input is: a data-flow property.
        "aegis.python.security.weak-hash-token",
        # Reading a predictable file matters only for what its content is used for (Qodo PR #15).
        "aegis.python.security.hardcoded-tmp-path-read",
        # Registration alone does not show what is logged (Qodo PR #15 round 2).
        "aegis.python.sqlite.trace-callback-logs-queries",
    ):
        assert "aegis_exposure" not in blocks[rule_id], rule_id


def test_semgrep_passes_exposure_metadata_through() -> None:
    # The key must sit inside `metadata`, where Semgrep reports it under `extra.metadata`.
    exe = shutil.which("semgrep")
    if exe is None:
        pytest.skip("semgrep is not installed")
    proc = subprocess.run(
        [
            exe,
            "scan",
            "--json",
            "--quiet",
            "--metrics",
            "off",
            "--config",
            str(ROOT / "rules" / "python-security.yml"),
            str(ROOT / "tests" / "fixtures" / "rules" / "python-security.py"),
        ],
        shell=False,
        capture_output=True,
        text=True,
        timeout=300,
        env=_semgrep_env(),
        check=False,
    )
    results = json.loads(proc.stdout)["results"]
    by_rule = {r["check_id"].rsplit(".", 1)[-1]: r["extra"].get("metadata", {}) for r in results}
    assert by_rule["hardcoded-tmp-path"].get("aegis_exposure") == "flagged-line"
    assert "aegis_exposure" not in by_rule["os-system-non-literal"]
