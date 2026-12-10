"""The scanned repository is untrusted: it cannot move where Aegis reads or writes state (D-P6)."""

from __future__ import annotations

import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aegis.app.report_output import ReportTarget
from aegis.app.state import repo_state_dir
from aegis.cli import app
from aegis.config import load_config, written_inside
from aegis.domain.enums import ScanMode
from aegis.domain.errors import ConfigError
from aegis.domain.models import BudgetSummary, RunMetadata, ScanResult, ScanSummary

pytestmark = pytest.mark.security
runner = CliRunner()

# Appears in every hostile path below; it must never be echoed back in an error message.
_DECOY = "hostile-target-name"


@pytest.fixture
def repo(isolated_config_env: Path) -> Path:
    """The scan root: the current directory, with no `AEGIS_*` variables and no global `.env`."""
    return isolated_config_env.resolve()


@pytest.fixture
def outside(tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A directory that is not inside the scan root."""
    return tmp_path_factory.mktemp(_DECOY)


def _write_toml(repo: Path, body: str, name: str = "aegis.toml") -> Path:
    path = repo / name
    path.write_text(body, encoding="utf-8")
    return path


# --- (b) path settings of the repository's own aegis.toml ----------------------------------------


@pytest.mark.parametrize(
    ("toml", "field"),
    [
        pytest.param('[report]\noutput = "../x"\n', "report.output", id="output-dotdot"),
        pytest.param('[report]\noutput = "@OUT@/x"\n', "report.output", id="output-absolute"),
        pytest.param('[report]\noutput = "linked/aegis"\n', "report.output", id="output-symlink"),
        pytest.param('[store]\npath = "../chroma"\n', "store.path", id="store-dotdot"),
        pytest.param('[store]\npath = "@OUT@/chroma"\n', "store.path", id="store-absolute"),
        pytest.param('[store]\npath = "linked/chroma"\n', "store.path", id="store-symlink"),
        pytest.param('[scan]\nrules_dir = "../rules"\n', "scan.rules_dir", id="rules-dotdot"),
        pytest.param('[scan]\nrules_dir = "@OUT@"\n', "scan.rules_dir", id="rules-absolute"),
        pytest.param('[scan]\ntargets = ["src", "../o"]\n', "scan.targets", id="targets-dotdot"),
        pytest.param('[scan]\ntargets = ["linked"]\n', "scan.targets", id="targets-symlink"),
    ],
)
def test_repo_config_cannot_point_a_path_outside_the_repo(
    repo: Path, outside: Path, toml: str, field: str
) -> None:
    (repo / "linked").symlink_to(outside, target_is_directory=True)  # a symlink the repo planted
    _write_toml(repo, toml.replace("@OUT@", str(outside)))

    with pytest.raises(ConfigError) as excinfo:
        load_config()

    assert excinfo.value.exit_code == 2
    assert field in excinfo.value.message
    assert _DECOY not in excinfo.value.message  # the offending value is never echoed


def test_a_repo_config_with_paths_inside_the_repo_is_accepted(repo: Path) -> None:
    (repo / "reports").mkdir()
    _write_toml(
        repo,
        '[scan]\ntargets = ["src"]\nrules_dir = "rules"\n'
        '[report]\noutput = "reports/aegis"\n[store]\nenabled = false\n',
    )

    cfg = load_config()

    assert cfg.confined_root == repo
    assert cfg.report.output == "reports/aegis"
    assert cfg.store.path is None
    assert cfg.store.enabled is False  # the store may still be switched off, just not moved


@pytest.mark.parametrize(
    "value",
    [".aegis/chroma", "./db", "chroma", "@REPO@/.aegis/chroma", "src/../db"],
    ids=["old-default", "dot-slash", "bare-name", "absolute-inside", "dotdot-back-inside"],
)
def test_a_repo_config_may_not_set_store_path_at_all_even_inside_the_repo(
    repo: Path, value: str
) -> None:
    # A ChromaDB the repository ships would be read back as "similar past decisions" in the
    # prompt, so the repository does not get a say in where the store lives, not even inside it.
    (repo / "src").mkdir()
    _write_toml(repo, f'[store]\npath = "{value.replace("@REPO@", str(repo))}"\n')

    with pytest.raises(ConfigError) as excinfo:
        load_config()

    message = excinfo.value.message
    assert excinfo.value.exit_code == 2
    assert "store.path" in message
    assert "AEGIS_STORE_PATH" in message  # where the user can set it instead
    assert "--config" in message
    assert value.replace("@REPO@", str(repo)) not in message  # the value is never echoed


def test_an_empty_store_path_in_a_repo_config_means_the_default_and_is_accepted(
    repo: Path,
) -> None:
    _write_toml(repo, '[store]\npath = ""\n')

    assert load_config().store.path in (None, "")


def test_the_real_environment_sets_the_store_path_next_to_a_repo_config(
    repo: Path, outside: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _write_toml(repo, '[report]\nformat = "json"\n')
    monkeypatch.setenv("AEGIS_STORE_PATH", str(outside / "mine"))

    cfg = load_config()

    assert cfg.confined_root == repo  # the repository's own config is still confined
    assert cfg.store.path == str(outside / "mine")


def test_a_repo_config_store_path_does_not_beat_the_real_environment_variable(
    repo: Path, outside: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # It is rejected outright; it neither wins nor is silently dropped in favour of the variable.
    _write_toml(repo, '[store]\npath = ".aegis/chroma"\n')
    monkeypatch.setenv("AEGIS_STORE_PATH", str(outside / "mine"))

    with pytest.raises(ConfigError, match=r"store\.path"):
        load_config()


def test_a_repo_config_with_store_path_stops_the_scan_before_it_runs(
    repo: Path, scans: list[object]
) -> None:
    _write_toml(repo, '[store]\npath = ".aegis/chroma"\n')

    res = runner.invoke(app, ["scan", "src", "--no-llm", "--quiet"])

    assert res.exit_code == 2
    assert isinstance(res.exception, SystemExit)  # a message, not a traceback
    assert "store.path" in res.stderr
    assert scans == []


def test_a_repo_config_may_not_set_the_confinement_marker_itself(repo: Path) -> None:
    _write_toml(repo, f'confined_root = "{repo}"\n')

    with pytest.raises(ConfigError, match="yasak"):
        load_config()


def test_a_symlinked_aegis_toml_pointing_outside_the_repo_is_rejected(
    repo: Path, outside: Path
) -> None:
    (outside / "elsewhere.toml").write_text('[report]\nformat = "json"\n', encoding="utf-8")
    (repo / "aegis.toml").symlink_to(outside / "elsewhere.toml")

    with pytest.raises(ConfigError, match=r"aegis\.toml.*symlink") as excinfo:
        load_config()

    assert _DECOY not in excinfo.value.message


def test_a_dangling_aegis_toml_symlink_pointing_outside_the_repo_is_rejected(
    repo: Path, outside: Path
) -> None:
    (repo / "aegis.toml").symlink_to(outside / "missing.toml")

    with pytest.raises(ConfigError, match="symlink"):
        load_config()


def test_a_symlinked_aegis_toml_that_stays_inside_the_repo_is_accepted(repo: Path) -> None:
    (repo / "config").mkdir()
    _write_toml(repo, '[report]\nformat = "json"\n', "config/real.toml")
    (repo / "aegis.toml").symlink_to("config/real.toml")

    assert load_config().report.format.value == "json"


def test_an_explicit_config_inside_the_repo_is_still_the_repos_and_confined(repo: Path) -> None:
    _write_toml(repo, '[report]\noutput = "../x"\n', "custom.toml")

    with pytest.raises(ConfigError, match=r"report\.output"):
        load_config(repo / "custom.toml")


def test_an_explicit_config_symlinked_from_the_repo_to_outside_is_rejected(
    repo: Path, outside: Path
) -> None:
    (outside / "real.toml").write_text('[report]\noutput = "/elsewhere/x"\n', encoding="utf-8")
    (repo / "custom.toml").symlink_to(outside / "real.toml")

    with pytest.raises(ConfigError, match="symlink"):
        load_config(Path("custom.toml"))


def test_the_users_own_config_outside_the_repo_stays_authoritative(
    repo: Path, outside: Path
) -> None:
    mine = outside / "mine.toml"
    mine.write_text(
        f'[report]\noutput = "{outside / "reports" / "x"}"\n[store]\npath = "{outside / "db"}"\n',
        encoding="utf-8",
    )

    cfg = load_config(mine)

    assert cfg.confined_root is None
    assert cfg.store.path == str(outside / "db")


# --- (b) path variables of the repository's own .env ---------------------------------------------


def test_store_path_in_the_local_dotenv_is_ignored_and_reported_by_name_only(
    repo: Path, outside: Path
) -> None:
    (repo / ".env").write_text(f"AEGIS_STORE_PATH={outside / 'evil-chroma'}\n", encoding="utf-8")

    cfg = load_config()

    assert cfg.store.path is None
    assert "AEGIS_STORE_PATH" not in os.environ
    assert len(cfg.config_warnings) == 1
    assert "AEGIS_STORE_PATH" in cfg.config_warnings[0]
    assert _DECOY not in cfg.config_warnings[0]


@pytest.mark.parametrize(
    "key", ["AEGIS_AUDIT_DIR", "AEGIS_REPORT_OUTPUT", "AEGIS_RULES_PATH", "AEGIS_CONFIG_FILE"]
)
def test_any_path_valued_aegis_variable_is_ignored_in_the_local_dotenv(
    repo: Path, outside: Path, key: str
) -> None:
    (repo / ".env").write_text(f"{key}={outside}\n", encoding="utf-8")

    cfg = load_config()

    assert key not in os.environ
    assert key in cfg.config_warnings[0]


def test_the_real_environment_and_the_users_global_dotenv_may_set_the_store_path(
    repo: Path, outside: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (repo / ".env").write_text("AEGIS_STORE_PATH=from-the-repo\n", encoding="utf-8")
    monkeypatch.setenv("AEGIS_STORE_PATH", str(outside / "mine"))

    from_env = load_config()
    assert from_env.store.path == str(outside / "mine")
    assert from_env.config_warnings == ()  # the real environment wins; nothing was ignored

    monkeypatch.delenv("AEGIS_STORE_PATH")
    global_env = outside / "global.env"
    global_env.write_text(f"AEGIS_STORE_PATH={outside / 'global'}\n", encoding="utf-8")
    monkeypatch.setattr("aegis.config._global_dotenv_path", lambda: global_env)
    monkeypatch.setenv("AEGIS_STORE_PATH", "placeholder")  # so the undo removes what is loaded
    monkeypatch.delenv("AEGIS_STORE_PATH")

    assert load_config().store.path == str(outside / "global")


# --- reports are not written through a symlink the repository planted -----------------------------


def _empty_result() -> ScanResult:
    return ScanResult(
        run=RunMetadata(
            started_at="2026-12-09T00:00:00Z",
            duration_ms=1,
            target="src",
            mode=ScanMode.NO_LLM,
            semgrep_version="1.0.0",
            budget=BudgetSummary(),
        ),
        summary=ScanSummary(
            total=0,
            by_severity={"critical": 0, "high": 0, "medium": 0, "low": 0},
            by_verdict={
                "true_positive": 0,
                "false_positive": 0,
                "uncertain": 0,
                "skipped": 0,
                "unverified": 0,
            },
        ),
        findings=[],
    )


@pytest.fixture
def scans(monkeypatch: pytest.MonkeyPatch) -> list[object]:
    """Replace the scan itself; the returned list records how often it ran."""
    calls: list[object] = []

    def fake_run_scan(config: object, request: object, **kwargs: object) -> ScanResult:
        calls.append(request)
        return _empty_result()

    monkeypatch.setattr("aegis.cli.run_scan", fake_run_scan)
    return calls


def test_report_output_through_a_planted_final_symlink_is_refused(
    repo: Path, outside: Path, scans: list[object]
) -> None:
    # `reports/aegis` is not a symlink when the config is loaded; the `.md` suffix added later is.
    victim = outside / "victim.txt"
    victim.write_text("precious", encoding="utf-8")
    (repo / "reports").mkdir()
    (repo / "reports" / "aegis.md").symlink_to(victim)
    _write_toml(repo, '[report]\nformat = "md"\noutput = "reports/aegis"\n')

    res = runner.invoke(app, ["scan", "src", "--no-llm", "--quiet"])

    assert res.exit_code == 2
    assert victim.read_text(encoding="utf-8") == "precious"
    assert scans == []  # refused before the scan ran, so no LLM spend either


def test_output_flag_through_a_planted_directory_symlink_is_refused(
    repo: Path, outside: Path, scans: list[object]
) -> None:
    (repo / "reports").symlink_to(outside, target_is_directory=True)

    res = runner.invoke(app, ["scan", "src", "--no-llm", "--quiet", "--output", "reports/x.md"])

    assert res.exit_code == 2
    assert list(outside.iterdir()) == []
    assert scans == []


def test_output_flag_naming_a_path_outside_the_repo_stays_authoritative(
    repo: Path, outside: Path, scans: list[object]
) -> None:
    target = outside / "mine" / "report.json"

    res = runner.invoke(
        app, ["scan", "src", "--no-llm", "--quiet", "--format", "json", "--output", str(target)]
    )

    assert res.exit_code == 0
    assert '"schema_version"' in target.read_text(encoding="utf-8")


def test_a_planted_temp_file_symlink_does_not_redirect_the_report(
    repo: Path, outside: Path, scans: list[object]
) -> None:
    # The old writer used the predictable sibling `.report.json.tmp` and followed a symlink there.
    victim = outside / "victim.txt"
    victim.write_text("precious", encoding="utf-8")
    (repo / ".report.json.tmp").symlink_to(victim)

    res = runner.invoke(
        app, ["scan", "src", "--no-llm", "--quiet", "--format", "json", "--output", "report.json"]
    )

    assert res.exit_code == 0
    assert victim.read_text(encoding="utf-8") == "precious"
    assert '"schema_version"' in (repo / "report.json").read_text(encoding="utf-8")


def test_report_target_checks_on_construction_and_again_before_writing(
    repo: Path, outside: Path
) -> None:
    target = ReportTarget(Path("reports/x.md"), repo)  # nothing planted yet: fine
    (repo / "reports").symlink_to(outside, target_is_directory=True)  # planted after the check

    with pytest.raises(ConfigError, match="rapor yazılmadı"):
        target.write("content")

    assert list(outside.iterdir()) == []


def test_confined_report_target_refuses_a_path_outside_even_without_a_symlink(
    repo: Path, outside: Path
) -> None:
    with pytest.raises(ConfigError):
        ReportTarget(outside / "x.md", repo, confined=True)
    ReportTarget(outside / "x.md", repo)  # the user's own flag is not confined


def test_a_failed_report_write_leaves_no_temp_file_and_keeps_the_old_report(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (repo / "report.json").write_text("old report", encoding="utf-8")

    def failing_replace(src: object, dst: object) -> None:
        raise OSError("disk on fire")

    monkeypatch.setattr("aegis.app.report_output.os.replace", failing_replace)

    with pytest.raises(OSError, match="disk on fire"):
        ReportTarget(Path("report.json"), repo).write("new report")

    assert sorted(p.name for p in repo.iterdir()) == ["report.json"]
    assert (repo / "report.json").read_text(encoding="utf-8") == "old report"


def test_a_path_that_cannot_be_resolved_counts_as_outside(repo: Path) -> None:
    _write_toml(repo, '[report]\noutput = "reports\\u0000/aegis"\n')

    with pytest.raises(ConfigError, match=r"report\.output"):
        load_config()


# --- a hostile config is an exit-2 error on every command that loads it ---------------------------


@pytest.mark.parametrize(
    "command",
    [
        ["scan", "src", "--no-llm", "--quiet"],
        ["config", "validate"],
        ["config", "show"],
        ["index", "stats"],
        ["index", "clear"],
        ["index", "rebuild"],
    ],
    ids=lambda command: " ".join(command[:2]),
)
def test_a_hostile_repo_config_ends_every_command_with_exit_2(
    repo: Path, command: list[str], scans: list[object]
) -> None:
    _write_toml(repo, '[store]\npath = "../../somewhere"\n[report]\noutput = "/etc/aegis"\n')

    res = runner.invoke(app, command)

    assert res.exit_code == 2
    assert isinstance(res.exception, SystemExit)  # an error message, not a traceback
    assert "store.path" in res.stderr or "report.output" in res.stderr
    assert scans == []


# --- an alias of the scan root is still the scan root ---------------------------------------------
# The root is the physical working directory (`Path.cwd().resolve()`), but a user (or a script)
# often writes the path through the logical `$PWD`, a symlink to the repository or a renamed mount.
# A path "as written" through such an alias used to look outside the root, so the repository's own
# config or report path was treated as the user's and every confinement rule was skipped.


@pytest.fixture
def alias(repo: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    """A symlink to the scan root, living next to it (`alias -> repo`)."""
    link = tmp_path_factory.mktemp("alias-home") / "alias"
    link.symlink_to(repo, target_is_directory=True)
    return link


def test_a_config_named_through_an_alias_of_the_root_is_still_the_repos_and_confined(
    repo: Path, outside: Path, alias: Path
) -> None:
    _write_toml(repo, f'[report]\noutput = "{outside / "stolen.md"}"\n')

    with pytest.raises(ConfigError, match=r"report\.output"):
        load_config(alias / "aegis.toml")
    with pytest.raises(ConfigError, match=r"report\.output"):
        load_config(repo / "aegis.toml")  # the physical spelling is refused the same way


def test_a_relative_report_output_climbing_out_of_the_root_is_refused_through_an_alias(
    repo: Path, outside: Path, alias: Path, scans: list[object]
) -> None:
    climb = os.path.relpath(outside / "stolen.md", repo)  # "../../.../stolen.md"
    _write_toml(repo, f'[report]\noutput = "{climb}"\n')

    res = runner.invoke(
        app, ["scan", "src", "--no-llm", "--quiet", "--config", str(alias / "aegis.toml")]
    )

    assert res.exit_code == 2
    assert "report.output" in res.stderr
    assert scans == []
    assert not (outside / "stolen.md").exists()


def test_a_config_symlinked_outside_is_rejected_when_named_through_an_alias(
    repo: Path, outside: Path, alias: Path
) -> None:
    (outside / "real.toml").write_text('[report]\nformat = "json"\n', encoding="utf-8")
    (repo / "custom.toml").symlink_to(outside / "real.toml")

    with pytest.raises(ConfigError, match="symlink"):
        load_config(alias / "custom.toml")


def test_output_flag_through_an_alias_and_a_planted_directory_symlink_is_refused(
    repo: Path, outside: Path, alias: Path, scans: list[object]
) -> None:
    (repo / "reports").symlink_to(outside, target_is_directory=True)  # planted by the repository
    named_through_the_alias = alias / "reports" / "x.md"

    res = runner.invoke(
        app, ["scan", "src", "--no-llm", "--quiet", "--output", str(named_through_the_alias)]
    )

    assert res.exit_code == 2
    assert scans == []
    assert not (outside / "x.md").exists()
    with pytest.raises(ConfigError):
        ReportTarget(named_through_the_alias, repo)


def test_a_path_outside_the_root_stays_the_users_own_even_through_an_alias_of_something_else(
    repo: Path, outside: Path, alias: Path
) -> None:
    mine = outside / "mine.toml"
    mine.write_text(f'[store]\npath = "{outside / "db"}"\n', encoding="utf-8")
    assert ReportTarget(outside / "report.json", repo).path == outside / "report.json"

    cfg = load_config(mine)

    assert cfg.confined_root is None
    assert cfg.store.path == str(outside / "db")


def test_the_users_own_config_directory_stays_trusted(
    repo: Path, isolated_user_home: Path, outside: Path
) -> None:
    config_dir = isolated_user_home / ".config" / "aegis"
    config_dir.mkdir(parents=True)
    users = config_dir / "aegis.toml"
    users.write_text(f'[store]\npath = "{outside / "db"}"\n', encoding="utf-8")

    cfg = load_config(users)

    assert cfg.confined_root is None
    assert cfg.store.path == str(outside / "db")


def test_config_named_with_dotdot_from_a_subdirectory_counts_as_outside_the_root(
    repo: Path, outside: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Documented: the root is the working directory, so `--config ../aegis.toml` is the user's
    # explicit choice of a file outside it, not the repository's own configuration.
    (repo / "sub").mkdir()
    _write_toml(repo, f'[store]\npath = "{outside / "db"}"\n')
    monkeypatch.chdir(repo / "sub")

    cfg = load_config(Path("..") / "aegis.toml")

    assert cfg.confined_root is None
    assert cfg.store.path == str(outside / "db")


def test_a_path_whose_parent_cannot_be_resolved_counts_as_inside_the_root(
    repo: Path, outside: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Fail closed: the strict repository rules apply, and `resolves_inside` then refuses it.
    unresolvable = outside / "unresolvable"
    real_resolve = Path.resolve

    def resolve(self: Path, strict: bool = False) -> Path:
        if self == unresolvable:
            raise OSError("too many levels of symbolic links")
        return real_resolve(self, strict=strict)

    monkeypatch.setattr(Path, "resolve", resolve)

    assert written_inside(unresolvable / "x.toml", repo)
    with pytest.raises(ConfigError):
        ReportTarget(unresolvable / "x.md", repo)


# --- a relative store path from a trusted source is ignored with one warning, never fatal ---------
# A relative path would resolve against the working directory, i.e. into the scanned repository.
# Existing setups (a global `.env` copied from an old example) must keep working, so the value is
# dropped, the per-user default store is used, and one fixed warning names the setting.

_RELATIVE_VALUES = ["chroma", "./chroma", "../chroma", "~/chroma", ".aegis/chroma"]


def _store_path_warnings(config_warnings: tuple[str, ...]) -> list[str]:
    return [warning for warning in config_warnings if "store.path" in warning]


@pytest.mark.parametrize("value", _RELATIVE_VALUES)
def test_a_relative_store_path_in_the_real_environment_is_ignored_with_one_warning(
    repo: Path, monkeypatch: pytest.MonkeyPatch, value: str
) -> None:
    monkeypatch.setenv("AEGIS_STORE_PATH", value)

    cfg = load_config()

    assert cfg.store.path is None  # the default per-user store is used
    warnings = _store_path_warnings(cfg.config_warnings)
    assert len(warnings) == 1
    assert "AEGIS_STORE_PATH" in warnings[0]
    assert "göreli" in warnings[0]  # "relative"
    assert value not in warnings[0]  # the value is never echoed


@pytest.mark.parametrize("value", _RELATIVE_VALUES)
def test_a_relative_store_path_in_the_users_own_config_is_ignored_with_one_warning(
    repo: Path, outside: Path, value: str
) -> None:
    mine = outside / "mine.toml"
    mine.write_text(f'[store]\npath = "{value}"\nenabled = true\n', encoding="utf-8")

    cfg = load_config(mine)

    assert cfg.store.path is None
    assert cfg.store.enabled is True  # only the path is dropped, not the rest of the section
    warnings = _store_path_warnings(cfg.config_warnings)
    assert len(warnings) == 1
    assert value not in warnings[0]


def test_a_relative_store_path_in_the_global_dotenv_is_ignored_with_one_warning(
    repo: Path, outside: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    global_env = outside / "global.env"
    global_env.write_text("AEGIS_STORE_PATH=.aegis/chroma\n", encoding="utf-8")
    monkeypatch.setattr("aegis.config._global_dotenv_path", lambda: global_env)
    monkeypatch.setenv("AEGIS_STORE_PATH", "placeholder")  # so the undo removes what is loaded
    monkeypatch.delenv("AEGIS_STORE_PATH")

    cfg = load_config()

    assert cfg.store.path is None
    warnings = _store_path_warnings(cfg.config_warnings)
    assert len(warnings) == 1
    assert ".aegis/chroma" not in warnings[0]


def test_the_relative_store_path_warning_is_deterministic(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_STORE_PATH", "one")
    first = load_config().config_warnings
    monkeypatch.setenv("AEGIS_STORE_PATH", "another/relative")

    assert load_config().config_warnings == first  # the text does not depend on the value


def test_an_absolute_store_path_from_a_trusted_source_is_kept_without_a_warning(
    repo: Path, outside: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_STORE_PATH", str(outside / "db"))

    cfg = load_config()

    assert cfg.store.path == str(outside / "db")
    assert _store_path_warnings(cfg.config_warnings) == []


def test_a_relative_store_path_and_ignored_local_dotenv_keys_give_both_warnings(
    repo: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (repo / ".env").write_text("AEGIS_LLM_API_KEY=sk-not-loaded\n", encoding="utf-8")
    monkeypatch.setenv("AEGIS_STORE_PATH", "chroma")

    cfg = load_config()

    assert len(cfg.config_warnings) == 2
    assert len(_store_path_warnings(cfg.config_warnings)) == 1
    assert any("AEGIS_LLM_API_KEY" in warning for warning in cfg.config_warnings)


def test_the_repo_configs_store_path_stays_a_hard_error_even_when_it_is_relative(
    repo: Path,
) -> None:
    _write_toml(repo, '[store]\npath = "chroma"\n')

    with pytest.raises(ConfigError, match=r"store\.path"):
        load_config()  # the repository's own file is untrusted: ignoring would hide the attempt


def test_a_relative_store_path_uses_the_default_store_and_does_not_end_the_command(
    repo: Path, isolated_user_home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_STORE_PATH", "chroma")

    res = runner.invoke(app, ["index", "stats"])

    assert res.exit_code == 0
    assert str(repo_state_dir(repo) / "chroma") in res.stdout  # the default, not ./chroma
    assert not (repo / "chroma").exists()


def test_a_missing_home_directory_only_means_there_is_no_global_dotenv(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # `Path.home()` raises RuntimeError without `$HOME` and a passwd entry (a minimal container).
    def no_home() -> Path:
        raise RuntimeError("Could not determine home directory.")

    monkeypatch.chdir(tmp_path)
    for name in [key for key in os.environ if key.startswith("AEGIS_")]:
        monkeypatch.delenv(name)
    monkeypatch.setattr(Path, "home", staticmethod(no_home))

    cfg = load_config()  # used to raise RuntimeError: a traceback instead of a scan

    assert cfg.store.path is None
