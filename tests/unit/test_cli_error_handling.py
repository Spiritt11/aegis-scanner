"""CLI commands that load the configuration report a failure as a message, not a traceback."""

from __future__ import annotations

from pathlib import Path

import pytest
from click.testing import Result
from typer.testing import CliRunner

from aegis.cli import app
from aegis.domain.errors import EnrichmentError
from aegis.persistence import DecisionStore

pytestmark = pytest.mark.unit
runner = CliRunner()

# Each of these reads `aegis.toml` / `AEGIS_*` first, so an invalid setting must stop it cleanly.
_CONFIG_COMMANDS = [
    pytest.param(["scan", "app.py"], id="scan"),
    pytest.param(["triage", "report.json"], id="triage"),
    pytest.param(["config", "validate"], id="config-validate"),
    pytest.param(["config", "show"], id="config-show"),
    pytest.param(["index", "stats"], id="index-stats"),
    pytest.param(["index", "clear"], id="index-clear"),
    pytest.param(["index", "rebuild"], id="index-rebuild"),
]
_INVALID_CONFIGS = ["broken-toml", "missing-config-file", "invalid-network-env"]


def _invalid_config_args(kind: str, root: Path, monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """Put one kind of invalid configuration in place; return the `--config` arguments it needs."""
    if kind == "invalid-network-env":
        monkeypatch.setenv("AEGIS_ALLOW_NETWORK", "maybe")
        return []
    if kind == "missing-config-file":
        return ["--config", str(root / "does-not-exist.toml")]
    broken = root / "aegis.toml"
    broken.write_text("[store\nbroken", encoding="utf-8")
    return ["--config", str(broken)]


def _assert_clean_failure(res: Result, *, exit_code: int) -> None:
    # An exception that escaped the command (a traceback in a real shell) is not a `SystemExit`.
    assert isinstance(res.exception, SystemExit), repr(res.exception)
    assert res.exit_code == exit_code, res.output
    assert res.stderr.startswith("Hata: "), res.stderr
    assert res.stdout == ""
    assert "Traceback" not in res.output


@pytest.mark.parametrize("kind", _INVALID_CONFIGS)
@pytest.mark.parametrize("command", _CONFIG_COMMANDS)
def test_cli_command_with_invalid_config_exits_2_with_a_message_on_stderr(
    isolated_config_env: Path,
    monkeypatch: pytest.MonkeyPatch,
    command: list[str],
    kind: str,
) -> None:
    extra = _invalid_config_args(kind, isolated_config_env, monkeypatch)

    res = runner.invoke(app, [*command, *extra])

    _assert_clean_failure(res, exit_code=2)


@pytest.mark.parametrize("command", ["stats", "clear"])
def test_cli_index_command_exits_1_when_the_store_raises_a_non_fatal_error_class(
    isolated_config_env: Path, monkeypatch: pytest.MonkeyPatch, command: str
) -> None:
    # `EnrichmentError.exit_code` is 0 ("non-fatal" for scan); `aegis index` has no other product,
    # so the failure must not read as success.
    def _fail(self: object) -> None:
        raise EnrichmentError("ChromaDB bozuk")

    monkeypatch.setattr(DecisionStore, command, _fail)

    res = runner.invoke(app, ["index", command])

    _assert_clean_failure(res, exit_code=1)
    assert "ChromaDB bozuk" in res.stderr
