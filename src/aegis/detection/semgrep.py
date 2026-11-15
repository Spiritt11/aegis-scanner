"""Semgrep subprocess adapter (shell=False, strict JSON parsing)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

from aegis.domain.errors import ScannerError

_MAX_FILES_PER_BATCH = 250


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
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise ScannerError(f"Semgrep sürümü alınamadı: {exc}") from exc

        if proc.returncode != 0:
            raise ScannerError(f"Semgrep --version hata verdi: {proc.stderr.strip()}")

        self._cached_version = proc.stdout.strip().splitlines()[0].strip()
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
        config_arg: str,
        timeout_sec: int,
    ) -> dict[str, Any]:
        args: list[str] = [exe, "scan", "--json", "--quiet", "--config", config_arg]
        if not self._allow_network:
            args.extend(["--metrics", "off"])
        args.extend(str(f) for f in batch)

        env: dict[str, str] | None = None
        if not self._allow_network:
            env = {**os.environ, "SEMGREP_SEND_METRICS": "off"}

        try:
            proc = subprocess.run(  # noqa: S603
                args,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
                env=env,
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
    ) -> dict[str, Any]:
        """Run Semgrep on `files` and return parsed JSON output."""
        if not files:
            return {"results": [], "errors": []}

        if rules_dir is not None and rules_dir.exists():
            config_arg = str(rules_dir)
        elif self._allow_network:
            config_arg = "auto"
        else:
            raise ScannerError(
                "Çevrimdışı modda (`--offline` / `allow_network=false`) yerel `--rules` "
                "dizini zorunludur; `--config auto` ağ erişimi gerektirir."
            )

        exe = self._resolve_binary()
        if len(files) <= _MAX_FILES_PER_BATCH:
            return self._scan_batch(exe, files, config_arg, timeout_sec)

        merged_results: list[Any] = []
        merged_errors: list[Any] = []
        for idx in range(0, len(files), _MAX_FILES_PER_BATCH):
            batch = files[idx : idx + _MAX_FILES_PER_BATCH]
            data = self._scan_batch(exe, batch, config_arg, timeout_sec)
            results = data.get("results")
            if isinstance(results, list):
                merged_results.extend(results)
            errors = data.get("errors")
            if isinstance(errors, list):
                merged_errors.extend(errors)
        return {"results": merged_results, "errors": merged_errors}
