"""Configuration loader for Aegis Scanner (`aegis.toml` + `AEGIS_*` environment variables)."""

from __future__ import annotations

import os
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Literal, TypeVar

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from aegis.domain.enums import ReportFormat
from aegis.domain.errors import ConfigError

_SECRET_CONFIG_KEYS = frozenset({"api_key", "secret", "password", "token"})
# Fields of `AegisConfig` that are filled from the environment only: the key and base URL steer
# where requests go, and the warnings end up in reports, so a (scanned-repo) `aegis.toml` must
# not be able to set them.
_ENV_ONLY_CONFIG_KEYS = frozenset({"llm_api_key", "llm_base_url", "config_warnings"})
# Languages `scan.languages` accepts. Keep in step with `detection.runner._LANGUAGE_EXTENSIONS`
# (the config layer must not import `detection`; a unit test compares the two).
SUPPORTED_LANGUAGES: tuple[str, ...] = ("python", "javascript", "typescript")
# The `.env` in the working directory belongs to the scanned (untrusted) repo, so it may only set
# Aegis options: never process-level variables such as `LD_PRELOAD` or `HTTPS_PROXY`.
_LOCAL_DOTENV_ALLOWED_PREFIX = "AEGIS_"
_LOCAL_DOTENV_BLOCKED_KEYS = frozenset(
    {"AEGIS_ALLOW_NETWORK", "AEGIS_LLM_BASE_URL", "AEGIS_LLM_API_KEY"}
)
# Ignored key names end up in reports, so only short identifier-like names are ever echoed.
_REPORTABLE_KEY_PATTERN = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_MAX_NAMED_IGNORED_KEYS = 10


class _StrictModel(BaseModel):
    # `hide_input_in_errors`: a validation error must never echo the offending value (it may be an
    # API key pasted into the wrong field), neither in the message nor in a chained traceback.
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)


def _known_language(value: str) -> str:
    """Normalize a language name and reject anything `detection` cannot scan."""
    language = value.strip().lower()
    if language not in SUPPORTED_LANGUAGES:
        raise ValueError(f"Desteklenmeyen dil; desteklenenler: {', '.join(SUPPORTED_LANGUAGES)}")
    return language


LanguageName = Annotated[str, AfterValidator(_known_language)]


class SchemaConfig(_StrictModel):
    version: int = 1


class ScanConfig(_StrictModel):
    targets: list[str] = Field(default_factory=lambda: ["src"])
    exclude: list[str] = Field(
        default_factory=lambda: ["tests/fixtures", "**/node_modules/**", "**/.venv/**"]
    )
    max_file_size_kb: int = Field(default=512, ge=1)
    # Non-empty and checked: a typo would otherwise match no file and give a silent, empty scan.
    languages: list[LanguageName] = Field(
        default_factory=lambda: list(SUPPORTED_LANGUAGES), min_length=1
    )
    rules_dir: str = "rules"
    semgrep_timeout_sec: int = Field(default=120, ge=5)
    exclude_tests: bool = True


class ReportConfig(_StrictModel):
    format: ReportFormat = ReportFormat.MD
    output: str | None = None
    include_false_positives: bool = False


class TriageConfig(_StrictModel):
    enabled: bool = True
    provider: Literal["openai", "anthropic", "ollama"] = "openai"
    model: str = "gpt-4o-mini"
    max_context_lines: int = Field(default=200, ge=10, le=500)
    jobs: int = Field(default=2, ge=1, le=32)
    min_confidence: float = Field(default=0.6, ge=0.0, le=1.0)
    lang: Literal["en", "tr"] = "en"
    request_delay_sec: float = Field(default=0.5, ge=0.0, le=30.0)


class BudgetConfig(_StrictModel):
    """LLM spend limits. `0` means "no limit" (`BudgetGuard`); negative or non-finite is invalid."""

    usd: float = Field(default=0.25, ge=0.0, allow_inf_nan=False)
    tokens: int = Field(default=100_000, ge=0)


class StoreConfig(_StrictModel):
    # `None` (or empty): the per-user, per-repository default under the state directory
    # (`aegis.app.state`), never a directory inside the scanned repository.
    path: str | None = None
    enabled: bool = True


class SecurityConfig(_StrictModel):
    allow_network: bool = False
    fail_on_lower_of_high: bool = False


class AegisConfig(_StrictModel):
    """Validated top-level configuration."""

    schema_info: SchemaConfig = Field(default_factory=SchemaConfig, alias="schema")
    scan: ScanConfig = Field(default_factory=ScanConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)
    triage: TriageConfig = Field(default_factory=TriageConfig)
    budget: BudgetConfig = Field(default_factory=BudgetConfig)
    store: StoreConfig = Field(default_factory=StoreConfig)
    security: SecurityConfig = Field(default_factory=SecurityConfig)

    # Populated strictly from environment variables (never from aegis.toml; see
    # `_ENV_ONLY_CONFIG_KEYS`). `repr=False` keeps the key and URL (may embed credentials) out of
    # `repr()`, logs and tracebacks; `exclude=True` keeps them out of dumps.
    llm_api_key: str | None = Field(default=None, exclude=True, repr=False)
    llm_base_url: str | None = Field(default=None, exclude=True, repr=False)
    config_warnings: tuple[str, ...] = Field(default=(), exclude=True)


def _check_forbidden_toml_keys(data: object, prefix: str = "") -> None:
    """Reject secret keys and environment-only fields anywhere in the TOML (never echo a value)."""
    if isinstance(data, dict):
        for key, value in data.items():
            full_key = f"{prefix}.{key}" if prefix else str(key)
            name = str(key).lower()
            if name in _SECRET_CONFIG_KEYS:
                raise ConfigError(
                    f"Config dosyasında secret alanı yasak ({full_key}). "
                    "Lütfen AEGIS_LLM_API_KEY ortam değişkenini kullanın."
                )
            if name in _ENV_ONLY_CONFIG_KEYS:
                raise ConfigError(
                    f"Config dosyasında {full_key} alanı yasak; bu değer yalnızca "
                    "ortam değişkenlerinden okunur (AEGIS_LLM_API_KEY, AEGIS_LLM_BASE_URL)."
                )
            _check_forbidden_toml_keys(value, full_key)
    elif isinstance(data, list):
        for item in data:
            _check_forbidden_toml_keys(item, prefix)


def _describe_validation_error(exc: ValidationError, section: str = "") -> str:
    """Summarize a validation error as `section.field: message` (never the rejected value)."""
    prefix = (section,) if section else ()
    return "; ".join(
        f"{'.'.join(str(part) for part in (*prefix, *err['loc']))}: {err['msg']}"
        for err in exc.errors(include_url=False)
    )


_ModelT = TypeVar("_ModelT", bound=BaseModel)
# Where an override came from, for error messages.
_FROM_ENV = "Ortam değişkeni"
_FROM_CLI = "Komut satırı"


def _with_updates(
    model: _ModelT, updates: Mapping[str, object], *, source: str, section: str
) -> _ModelT:
    """Return `model` (the `section` table of the config) with `updates` applied and re-validated.

    The single path for values that do not come from `aegis.toml` (environment variables and
    command-line flags), so they obey exactly the limits the file does.
    """
    if not updates:
        return model
    try:
        return type(model).model_validate({**model.model_dump(), **updates})
    except ValidationError as exc:
        detail = _describe_validation_error(exc, section)
        raise ConfigError(f"{source} doğrulama hatası: {detail}") from exc


def _parse_bool_env(value: str) -> bool:
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ConfigError("Geçersiz boolean ortam değişkeni değeri (true/false, 1/0, yes/no, on/off).")


def _is_rejected_key(key: str, allowed_prefix: str, blocked_keys: frozenset[str]) -> bool:
    """Return True when `key` must not be loaded under the given allow-list / block-list."""
    return key in blocked_keys or not key.startswith(allowed_prefix)


def _record_ignored_key(key: str, ignored: list[str]) -> None:
    """Remember a rejected key by name (never its value) unless the real environment sets it."""
    if key in os.environ or key in ignored or not _REPORTABLE_KEY_PATTERN.fullmatch(key):
        return
    ignored.append(key)


def _load_dotenv_if_present(
    dotenv_path: Path = Path(".env"),
    *,
    allowed_prefix: str = "",
    blocked_keys: frozenset[str] = frozenset(),
) -> list[str]:
    """Load key=value pairs from `.env` without overwriting existing env vars.

    Keys outside `allowed_prefix` (empty = any key) or listed in `blocked_keys` are not loaded;
    their names are returned so the caller can warn about them.
    """
    if not dotenv_path.is_file():
        return []
    try:
        lines = dotenv_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []
    ignored: list[str] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip().strip('"').strip("'")
        if not key or not val:
            continue
        if _is_rejected_key(key, allowed_prefix, blocked_keys):
            _record_ignored_key(key, ignored)
            continue
        if key not in os.environ:
            os.environ[key] = val
    return ignored


def _ignored_dotenv_warning(keys: list[str]) -> str:
    """Build the user-facing warning for rejected local `.env` keys (names only, capped)."""
    shown = ", ".join(keys[:_MAX_NAMED_IGNORED_KEYS])
    if len(keys) > _MAX_NAMED_IGNORED_KEYS:
        shown += f" (+{len(keys) - _MAX_NAMED_IGNORED_KEYS})"
    return (
        f"Güvenlik nedeniyle yerel `.env` dosyasından yalnızca `{_LOCAL_DOTENV_ALLOWED_PREFIX}*` "
        f"anahtarları yüklenir (hassas olanlar hariç); yoksayıldı: {shown}; "
        "ortam değişkeni veya `~/.config/aegis/.env` kullanın."
    )


def _global_dotenv_path() -> Path:
    """Return user-level global `.env` path (`~/.config/aegis/.env`)."""
    return Path.home() / ".config" / "aegis" / ".env"


def load_config(config_path: Path | None = None) -> AegisConfig:
    """Load configuration from `aegis.toml` (if present) and `AEGIS_*` env vars."""
    ignored_local = _load_dotenv_if_present(
        Path(".env"),
        allowed_prefix=_LOCAL_DOTENV_ALLOWED_PREFIX,
        blocked_keys=_LOCAL_DOTENV_BLOCKED_KEYS,
    )
    _load_dotenv_if_present(_global_dotenv_path())
    raw_data: dict[str, object] = {}

    if config_path is not None:
        if not config_path.exists():
            raise ConfigError(f"Yapılandırma dosyası bulunamadı: {config_path}")
        raw_data = _read_toml(config_path)
    else:
        default_path = Path("aegis.toml")
        if default_path.exists():
            raw_data = _read_toml(default_path)

    _check_forbidden_toml_keys(raw_data)

    try:
        cfg = AegisConfig.model_validate(raw_data)
    except ValidationError as exc:
        raise ConfigError(
            f"Yapılandırma doğrulama hatası: {_describe_validation_error(exc)}"
        ) from exc

    loaded = _apply_env_overrides(cfg)
    still_unset = [k for k in ignored_local if not os.getenv(k)]
    if still_unset:
        warning = _ignored_dotenv_warning(still_unset)
        return loaded.model_copy(update={"config_warnings": (warning,)})
    return loaded


def _given(**flags: object) -> dict[str, object]:
    """Keep only the flags the user actually passed."""
    return {name: value for name, value in flags.items() if value is not None}


def apply_cli_overrides(
    cfg: AegisConfig,
    *,
    jobs: int | None = None,
    budget_usd: float | None = None,
    budget_tokens: int | None = None,
    lang: str | None = None,
) -> AegisConfig:
    """Layer command-line flag values over `cfg` (CLI flag > `aegis.toml` > default).

    A flag that was not given (`None`) leaves the configured value alone. Given values pass
    through the same models as the file, so one set of limits (budget >= 0 and finite, jobs 1..32,
    lang `en` or `tr`) covers every entry point; a violation raises `ConfigError` (exit code 2).
    """
    triage = _with_updates(
        cfg.triage, _given(jobs=jobs, lang=lang), source=_FROM_CLI, section="triage"
    )
    budget = _with_updates(
        cfg.budget,
        _given(usd=budget_usd, tokens=budget_tokens),
        source=_FROM_CLI,
        section="budget",
    )
    return cfg.model_copy(update={"triage": triage, "budget": budget})


def _read_toml(path: Path) -> dict[str, object]:
    try:
        with path.open("rb") as fh:
            data = tomllib.load(fh)
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise ConfigError(f"Yapılandırma okunamadı ({path}): {exc}") from exc
    if not isinstance(data, dict):
        raise ConfigError(f"Geçersiz TOML kök nesnesi: {path}")
    return data


def _apply_env_overrides(cfg: AegisConfig) -> AegisConfig:
    updates_triage: dict[str, object] = {}
    if provider := os.getenv("AEGIS_LLM_PROVIDER"):
        updates_triage["provider"] = provider.strip().lower()
    if model := os.getenv("AEGIS_LLM_MODEL"):
        updates_triage["model"] = model.strip()

    updates_store: dict[str, object] = {}
    if store_path := os.getenv("AEGIS_STORE_PATH"):
        updates_store["path"] = store_path.strip()

    updates_security: dict[str, object] = {}
    if allow_net := os.getenv("AEGIS_ALLOW_NETWORK"):
        updates_security["allow_network"] = _parse_bool_env(allow_net)

    return cfg.model_copy(
        update={
            "triage": _with_updates(cfg.triage, updates_triage, source=_FROM_ENV, section="triage"),
            "store": _with_updates(cfg.store, updates_store, source=_FROM_ENV, section="store"),
            "security": _with_updates(
                cfg.security, updates_security, source=_FROM_ENV, section="security"
            ),
            "llm_api_key": os.getenv("AEGIS_LLM_API_KEY") or None,
            "llm_base_url": os.getenv("AEGIS_LLM_BASE_URL") or None,
        }
    )
