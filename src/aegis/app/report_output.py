"""Writing a report file without letting the scanned repository redirect the write (D-P6)."""

from __future__ import annotations

import os
import secrets
from dataclasses import dataclass
from pathlib import Path

from aegis.config import AegisConfig, lexically_inside, resolves_inside
from aegis.domain.enums import ReportFormat
from aegis.domain.errors import ConfigError


@dataclass(frozen=True)
class ReportTarget:
    """A report destination that has been checked against symlinks planted in the scan root.

    A path inside `root` as written must still resolve inside it: a symlink in the repository
    (`reports -> ~/.ssh`, `reports/aegis.md -> ~/.bashrc`) cannot move the write outside. A path
    outside `root` is the user's own choice and stays free, unless `confined`, which says the path
    was taken from the repository's own `aegis.toml`. `root` is a resolved path, normally the
    working directory; a relative `path` is relative to it.

    Constructing a target performs the check, so a bad destination fails before any scan work
    (or LLM spend) happens; `write` checks again right before writing.
    """

    path: Path
    root: Path
    confined: bool = False

    def __post_init__(self) -> None:
        self._check()

    def _check(self) -> None:
        if not (self.confined or lexically_inside(self.path, self.root)):
            return
        if not resolves_inside(self.path, self.root):
            raise ConfigError(
                "Rapor çıktı yolu çalışma dizininin dışına çıkıyor (repodaki bir symlink "
                "yazmayı yönlendiriyor olabilir); rapor yazılmadı."
            )

    def write(self, content: str) -> None:
        """Write `content` atomically: a fresh sibling file (never an existing path), then rename.

        The temporary name is random and created with `O_EXCL`, so a symlink planted under a
        predictable name cannot make the write land somewhere else.
        """
        self._check()
        destination = self.root / self.path
        destination.parent.mkdir(parents=True, exist_ok=True)
        tmp = destination.with_name(f".{destination.name}.{secrets.token_hex(8)}.tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.replace(tmp, destination)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise


def scan_report_target(
    output: Path | None, config: AegisConfig, fmt: ReportFormat, *, root: Path
) -> ReportTarget | None:
    """Where `aegis scan` writes its report; `None` means standard output.

    `--output` wins over `report.output`; a configured name without a suffix gets the format's.
    """
    if output is not None:
        return ReportTarget(output, root)
    if not config.report.output:
        return None
    configured = Path(config.report.output)
    path = configured if configured.suffix else configured.with_suffix(f".{fmt.value}")
    return ReportTarget(path, root, confined=config.confined_root is not None)
