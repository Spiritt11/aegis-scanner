"""Semgrep subprocess adapter (shell=False, strict JSON parsing)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from aegis.domain.errors import ScannerError


class SemgrepRunner:
    """Executes Semgrep as an isolated subprocess without shell expansion."""

    def __init__(self, binary: str = "semgrep") -> None:
        self._binary = binary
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

        exe = self._resolve_binary()
        args: list[str] = [exe, "scan", "--json", "--quiet"]

        if rules_dir is not None and rules_dir.exists():
            args.extend(["--config", str(rules_dir)])
        else:
            args.extend(["--config", "auto"])

        args.extend(str(f) for f in files)

        try:
            proc = subprocess.run(  # noqa: S603
                args,
                shell=False,
                capture_output=True,
                text=True,
                timeout=timeout_sec,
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
