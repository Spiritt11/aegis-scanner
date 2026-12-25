"""Semgrep subprocess adapter (shell=False, strict JSON parsing)."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from aegis.domain.errors import ScannerError

_MAX_FILES_PER_BATCH = 250

# Aegis's own rules: packaged as `aegis/_rules` in the wheel (pyproject `force-include`), or the
# repository's `rules/` directory in a source checkout / editable install.
_PACKAGED_RULES_DIR = Path(__file__).resolve().parents[1] / "_rules"
_CHECKOUT_RULES_DIR = Path(__file__).resolve().parents[3] / "rules"


# What counts as a Semgrep rule file: the single definition. `has_rule_files` is built on it, and
# the detector's fallback, the bundled-rules lookup and `aegis scan --rules` all use that.
_RULE_FILE_SUFFIXES = (".yml", ".yaml")


def iter_rule_files(directory: Path) -> Iterator[Path]:
    """Semgrep rule files anywhere below `directory` (`aegis rules` uses this too)."""
    for suffix in _RULE_FILE_SUFFIXES:
        for path in directory.rglob(f"*{suffix}"):
            if path.is_file():  # a directory may be named `x.yml`
                yield path


def has_rule_files(path: Path) -> bool:
    """True when `path` is a Semgrep rule file, or a directory holding at least one."""
    if path.is_file():
        return path.suffix in _RULE_FILE_SUFFIXES
    return path.is_dir() and next(iter_rule_files(path), None) is not None


def bundled_rules_dir() -> Path | None:
    """Return the directory holding Aegis's bundled Semgrep rules, if it is installed."""
    for candidate in (_PACKAGED_RULES_DIR, _CHECKOUT_RULES_DIR):
        if has_rule_files(candidate):
            return candidate
    return None


def _add_warnings(output: dict[str, Any], messages: list[str]) -> None:
    """Report adapter notices as `warn`-level entries of Semgrep's own `errors` list.

    `run_scan` already turns those into report warnings; they never abort the scan.
    """
    if not messages:
        return
    errors = output.get("errors")
    if not isinstance(errors, list):
        errors = []
        output["errors"] = errors
    errors.extend({"level": "warn", "message": message} for message in messages)


_RULE_ID_RE = re.compile(r"""^\s*(?:-\s+)?id:\s*["']?([\w.\-]+)["']?\s*(?:\#.*)?$""", re.MULTILINE)


def _local_rule_ids(config: Path) -> frozenset[str]:
    """Rule ids declared in a local rule file or directory (`id:` keys, no YAML parser needed)."""
    files = [config] if config.is_file() else sorted(iter_rule_files(config))
    ids: set[str] = set()
    for path in files:
        try:
            ids.update(_RULE_ID_RE.findall(path.read_text(encoding="utf-8", errors="replace")))
        except OSError:
            continue
    return frozenset(ids)


def _strip_rule_id_prefixes(output: dict[str, Any], known_ids: frozenset[str]) -> None:
    """Undo Semgrep's cwd-dependent prefix on local rule ids (`home.user.rules.<id>` -> `<id>`).

    The prefix leaks the local path into reports and, since fingerprints include the rule id,
    makes the same finding fingerprint differently per machine. Registry ids are left alone.
    """
    if not known_ids:
        return
    results = output.get("results")
    if not isinstance(results, list):
        return
    for item in results:
        if not isinstance(item, dict):
            continue
        check_id = str(item.get("check_id", ""))
        if check_id in known_ids:
            continue
        matches = [rid for rid in known_ids if check_id.endswith(f".{rid}")]
        if matches:
            item["check_id"] = max(matches, key=len)


def _target_arg(path: Path, root: Path | None) -> str:
    """`path` relative to `root` when it lies inside it, else unchanged."""
    if root is None:
        return str(path)
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return str(path)


def _usable_rules_dir(rules_dir: Path | None, root: Path | None) -> tuple[Path | None, str | None]:
    """Return `rules_dir` when Semgrep can use it as a local config, else None.

    A rule file, or a directory holding rule files, is usable. An existing directory without any
    (e.g. a code package named `rules/` in the scanned repository) must not replace the default
    rules: Semgrep would exit 7 ("No config given") and abort the whole scan. In that case a
    notice says why it was not used.
    """
    if rules_dir is None or not rules_dir.exists():
        return None, None
    if has_rule_files(rules_dir):
        return rules_dir, None
    notice = (
        f"'{_target_arg(rules_dir, root)}' içinde .yml/.yaml kural dosyası yok; "
        "kural dizini olarak kullanılmadı."
    )
    return None, notice


class SemgrepRunner:
    """Executes Semgrep as an isolated subprocess without shell expansion."""

    def __init__(self, binary: str = "semgrep", *, allow_network: bool = True) -> None:
        self._binary = binary
        self._allow_network = allow_network
        self._cached_version: str | None = None

    def _resolve_binary(self) -> str:
        path = shutil.which(self._binary)
        if path is None:
            raise ScannerError(
                "Semgrep bulunamadı. Kurmak için: `pipx install semgrep` veya "
                "`uv tool install semgrep`."
            )
        return path

    def _subprocess_env(self) -> dict[str, str]:
        env = {**os.environ, "SEMGREP_ENABLE_VERSION_CHECK": "0"}
        if not self._allow_network:
            env["SEMGREP_SEND_METRICS"] = "off"
        return env

    def get_version(self) -> str:
        """Return installed Semgrep version string."""
        if self._cached_version is not None:
            return self._cached_version

        exe = self._resolve_binary()
        try:
            proc = subprocess.run(  # noqa: S603
                [exe, "--version"],
                shell=False,
                capture_output=True,
                text=True,
                timeout=10,
                env=self._subprocess_env(),
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ScannerError(f"Semgrep sürümü alınamadı: {exc}") from exc

        if proc.returncode != 0:
            raise ScannerError(f"Semgrep --version hata verdi: {proc.stderr.strip()}")

        lines = proc.stdout.strip().splitlines()
        if not lines:
            raise ScannerError("Semgrep --version boş çıktı verdi.")
        self._cached_version = lines[0].strip()
        return self._cached_version

    def validate_rules(self, rules_dir: Path, *, timeout_sec: int = 30) -> None:
        """Validate Semgrep rule files in `rules_dir` via `semgrep --validate`."""
        exe = self._resolve_binary()
        try:
            proc = subprocess.run(  # noqa: S603
                [exe, "scan", "--validate", "--config", str(rules_dir)],
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                env=self._subprocess_env(),
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerError(
                f"Semgrep kural doğrulaması zaman aşımına uğradı ({timeout_sec} sn)."
            ) from exc
        except OSError as exc:
            raise ScannerError(f"Semgrep çalıştırılamadı: {exc}") from exc

        if proc.returncode != 0:
            snippet = (proc.stderr or proc.stdout or "").strip()[:500]
            raise ScannerError(f"Semgrep kural doğrulaması başarısız: {snippet}")

    def _scan_batch(
        self,
        exe: str,
        batch: list[Path],
        configs: list[str],
        timeout_sec: int,
        root: Path | None,
    ) -> dict[str, Any]:
        # `--jobs 1`: Semgrep's parallel mode silently dropped findings on large files and made the
        # result set differ between identical runs (DVPWA, 2026-11-19), breaking `--no-llm`
        # determinism. Single-job runs were complete and stable (~40% slower on PyGoat).
        args: list[str] = [exe, "scan", "--json", "--quiet", "--jobs", "1"]
        for config in configs:
            args.extend(["--config", config])
        if not self._allow_network:
            args.extend(["--metrics", "off"])
        # `--` ends option parsing: a repository file named like a flag (`--config=x.py`) must
        # stay a target. Targets are relative to `root` so that `paths:` filters with directory
        # patterns (`settings/*.py`, `tests/`) apply as they do in a normal Semgrep run.
        args.append("--")
        args.extend(_target_arg(f, root) for f in batch)

        env = self._subprocess_env()

        try:
            proc = subprocess.run(  # noqa: S603
                args,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                env=env,
                cwd=str(root) if root is not None else None,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ScannerError(
                f"Semgrep zaman aşımına uğradı ({timeout_sec} sn); kısmi sonuç kullanılmadı."
            ) from exc
        except OSError as exc:
            raise ScannerError(f"Semgrep çalıştırılamadı: {exc}") from exc

        if proc.returncode not in (0, 1):
            snippet = (proc.stderr or proc.stdout or "")[:500].strip()
            raise ScannerError(f"Semgrep hata kodu {proc.returncode}: {snippet}")

        try:
            parsed = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            raw_prefix = (proc.stdout or "")[:1024]
            raise ScannerError(
                f"Semgrep çıktısı geçerli JSON değil: {exc}. İlk 1KB: {raw_prefix!r}"
            ) from exc

        if not isinstance(parsed, dict):
            raise ScannerError("Semgrep JSON kökü dict değil.")
        return parsed

    def scan(
        self,
        files: list[Path],
        *,
        rules_dir: Path | None = None,
        timeout_sec: int = 120,
        root: Path | None = None,
    ) -> dict[str, Any]:
        """Run Semgrep on `files` and return parsed JSON output.

        With `root`, Semgrep runs in that directory and gets targets relative to it (paths in the
        output are then relative to `root` too).
        """
        if not files:
            return {"results": [], "errors": []}

        rules_dir, notice = _usable_rules_dir(rules_dir, root)
        local: list[Path] = []
        if rules_dir is not None:
            # Absolute: Semgrep may run in another directory (`root`).
            local = [rules_dir.resolve()]
            configs = [str(local[0])]
        elif self._allow_network:
            # Registry rules plus Aegis's own rules, which cover patterns the registry misses.
            bundled = bundled_rules_dir()
            local = [bundled] if bundled is not None else []
            configs = ["auto", *(str(p) for p in local)]
        else:
            raise ScannerError(
                "Çevrimdışı modda (`--offline` / `allow_network=false`) yerel `--rules` "
                "dizini zorunludur; `--config auto` ağ erişimi gerektirir."
                + (f" {notice}" if notice else "")
            )

        output = self._scan_all(files, configs, timeout_sec, root)
        known_ids: frozenset[str] = frozenset().union(*(_local_rule_ids(p) for p in local))
        _strip_rule_id_prefixes(output, known_ids)
        _add_warnings(output, [notice] if notice else [])
        return output

    def _scan_all(
        self, files: list[Path], configs: list[str], timeout_sec: int, root: Path | None
    ) -> dict[str, Any]:
        exe = self._resolve_binary()
        if len(files) <= _MAX_FILES_PER_BATCH:
            return self._scan_batch(exe, files, configs, timeout_sec, root)

        merged_results: list[Any] = []
        merged_errors: list[Any] = []
        for idx in range(0, len(files), _MAX_FILES_PER_BATCH):
            batch = files[idx : idx + _MAX_FILES_PER_BATCH]
            data = self._scan_batch(exe, batch, configs, timeout_sec, root)
            results = data.get("results")
            if isinstance(results, list):
                merged_results.extend(results)
            errors = data.get("errors")
            if isinstance(errors, list):
                merged_errors.extend(errors)
        return {"results": merged_results, "errors": merged_errors}
