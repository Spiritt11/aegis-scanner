"""Writing a report file without letting the scanned repository redirect the write (D-P6)."""

from __future__ import annotations

import contextlib
import os
import re
import secrets
import stat
import time
from dataclasses import dataclass
from pathlib import Path

from aegis.config import AegisConfig, resolves_inside, written_inside
from aegis.domain.enums import ReportFormat
from aegis.domain.errors import ConfigError

# A report is written through `.<name>.<random hex>.tmp` next to it. A process killed before the
# rename (SIGKILL, power loss) leaves that file behind; the next successful write removes such
# leftovers, but only once they are old enough not to belong to a run that is still writing.
_TEMP_TOKEN_BYTES = 8
STALE_TEMP_FILE_AGE_SEC = 60 * 60


def _temp_name(final_name: str) -> str:
    return f".{final_name}.{secrets.token_hex(_TEMP_TOKEN_BYTES)}.tmp"


def _temp_name_pattern(final_name: str) -> re.Pattern[str]:
    """Exactly the names `_temp_name(final_name)` can produce (lowercase hex, nothing around)."""
    return re.compile(rf"\.{re.escape(final_name)}\.[0-9a-f]{{{2 * _TEMP_TOKEN_BYTES}}}\.tmp")


def _remove_if_stale_regular_file(path: str, *, oldest_kept_mtime: float) -> None:
    """Delete `path` when it is a regular file last modified at or before `oldest_kept_mtime`.

    `lstat` does not follow links: a symlink (or directory, device, ...) under a temp-like name is
    left alone, and `unlink` removes only the entry itself, never what a link points to.
    """
    with contextlib.suppress(OSError):
        info = os.lstat(path)
        if stat.S_ISREG(info.st_mode) and info.st_mtime <= oldest_kept_mtime:
            os.unlink(path)


def _remove_stale_temp_files(destination: Path) -> None:
    """Best effort: delete old temp files that an interrupted write of `destination` left behind.

    Looks only at the directory of `destination` (no recursion) and only at names matching its
    own temp pattern, so no other file can be touched. Any `OSError` is swallowed: cleaning up
    must never make a report write fail.
    """
    pattern = _temp_name_pattern(destination.name)
    candidates: list[str] = []  # collected first: no entry is deleted while the listing is open
    with contextlib.suppress(OSError), os.scandir(destination.parent) as entries:
        candidates = [entry.path for entry in entries if pattern.fullmatch(entry.name)]
    oldest_kept_mtime = time.time() - STALE_TEMP_FILE_AGE_SEC
    for path in candidates:
        _remove_if_stale_regular_file(path, oldest_kept_mtime=oldest_kept_mtime)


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
        if not (self.confined or written_inside(self.path, self.root)):
            return
        if not resolves_inside(self.path, self.root):
            raise ConfigError(
                "Rapor çıktı yolu çalışma dizininin dışına çıkıyor (repodaki bir symlink "
                "yazmayı yönlendiriyor olabilir); rapor yazılmadı."
            )

    def write(self, content: str) -> None:
        """Write `content` atomically: a fresh sibling file (never an existing path), then rename.

        The temporary name is random and created with `O_EXCL`, so a symlink planted under a
        predictable name cannot make the write land somewhere else. After a successful rename,
        temp files that an earlier killed run left next to the report are removed
        (`_remove_stale_temp_files`).
        """
        self._check()
        destination = self.root / self.path
        destination.parent.mkdir(parents=True, exist_ok=True)
        tmp = destination.with_name(_temp_name(destination.name))
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
            os.replace(tmp, destination)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
        _remove_stale_temp_files(destination)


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
