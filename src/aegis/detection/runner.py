"""Target resolution, git diff filtering, and DetectionBackend protocol."""

from __future__ import annotations

import fnmatch
import hashlib
import os
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from aegis.domain.errors import TargetError

_GIT_TIMEOUT_SEC = 10

_LANGUAGE_EXTENSIONS: dict[str, frozenset[str]] = {
    "python": frozenset({".py"}),
    "javascript": frozenset({".js", ".jsx", ".mjs", ".cjs"}),
    "typescript": frozenset({".ts", ".tsx", ".mts", ".cts"}),
}


class DetectionBackend(Protocol):
    """Protocol for deterministic SAST scanners."""

    def get_version(self) -> str: ...

    def scan(
        self,
        files: list[Path],
        *,
        rules_dir: Path | None = None,
        timeout_sec: int = 120,
        root: Path | None = None,
    ) -> dict[str, Any]: ...


@dataclass
class TargetResolution:
    """Resolved target files and any non-fatal warnings."""

    root: Path
    files: list[Path]
    warnings: list[str] = field(default_factory=list)


def compute_repo_id(root: Path) -> str:
    """Compute a privacy-preserving SHA-256 repo identifier (never stores raw paths)."""
    identifier = str(root.resolve())
    git_bin = shutil.which("git")
    if git_bin is None:
        return f"sha256:{hashlib.sha256(identifier.encode('utf-8', errors='replace')).hexdigest()}"
    try:
        proc = subprocess.run(  # noqa: S603
            [git_bin, "-C", str(root), "remote", "get-url", "origin"],
            shell=False,
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            identifier = proc.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    digest = hashlib.sha256(identifier.encode("utf-8", errors="replace")).hexdigest()
    return f"sha256:{digest}"


def _allowed_extensions(languages: list[str]) -> frozenset[str]:
    exts: set[str] = set()
    for lang in languages:
        exts.update(_LANGUAGE_EXTENSIONS.get(lang.lower(), frozenset()))
    return frozenset(exts)


DEFAULT_TEST_EXCLUDES: tuple[str, ...] = (
    "tests",
    "test",
    "__tests__",
    "test_*.py",
    "*_test.py",
    "*.test.ts",
    "*.test.tsx",
    "*.test.js",
    "*.test.jsx",
    "*.spec.ts",
    "*.spec.tsx",
    "*.spec.js",
    "*.spec.jsx",
)

DEFAULT_VENDOR_EXCLUDES: tuple[str, ...] = (
    "vendor",
    "dist",
    "build",
    "*.min.js",
    "*.min.mjs",
    "*.min.css",
    "*.bundle.js",
)


def _matching_pattern(rel_posix: str, patterns: list[str]) -> str | None:
    """Return the first pattern in `patterns` that matches `rel_posix` (or any of its parts)."""
    parts = rel_posix.split("/")
    for pattern in patterns:
        if fnmatch.fnmatch(rel_posix, pattern) or fnmatch.fnmatch(f"/{rel_posix}", pattern):
            return pattern
        if any(fnmatch.fnmatch(part, pattern.strip("/")) for part in parts):
            return pattern
    return None


def _is_excluded(rel_posix: str, exclude_patterns: list[str]) -> bool:
    return _matching_pattern(rel_posix, exclude_patterns) is not None


def _validate_baseline(baseline: str) -> None:
    """Reject a `--baseline` value git would take for an option (`--output=x`) or ignore (empty).

    The value is placed at the start of a git argument (`<baseline>...HEAD`), so a leading `-`
    would be parsed as a git option. A leading-dash check works on every git version, unlike
    `--end-of-options` (git >= 2.24).
    """
    if not baseline.strip() or baseline.startswith("-") or "\0" in baseline:
        raise TargetError(f"Geçersiz git baseline değeri: {baseline!r}")


def _git_listed_paths(git_bin: str, root: Path, args: list[str], label: str) -> set[Path]:
    """Run `git -C root <args>` that prints NUL-separated paths; return them resolved."""
    try:
        proc = subprocess.run(  # noqa: S603
            [git_bin, "-C", str(root), *args],
            shell=False,
            capture_output=True,
            timeout=_GIT_TIMEOUT_SEC,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TargetError(f"Git diff çalıştırılamadı: {exc}") from exc

    if proc.returncode != 0:
        stderr = proc.stderr.decode("utf-8", errors="replace").strip() or "bilinmeyen git hatası"
        raise TargetError(f"Git baseline/diff çözümlenemedi ({label}): {stderr}")

    # NUL-separated (`-z`): git prints non-ASCII names as quoted octal escapes otherwise, which
    # never match a real path. `surrogateescape` keeps names that are not valid UTF-8 intact.
    names = proc.stdout.decode("utf-8", errors="surrogateescape").split("\0")
    return {(root / name).resolve() for name in names if name}


def _git_changed_files(root: Path, baseline: str | None) -> set[Path]:
    """Files changed since `baseline` (committed), or since HEAD incl. untracked files."""
    git_bin = shutil.which("git")
    if git_bin is None:
        raise TargetError("git komutu bulunamadı.")
    if baseline is not None:
        _validate_baseline(baseline)
        diff = ["diff", "--name-only", "-z", "--relative", f"{baseline}...HEAD"]
        return _git_listed_paths(git_bin, root, diff, baseline)

    diff = ["diff", "--name-only", "-z", "--relative", "HEAD"]
    changed = _git_listed_paths(git_bin, root, diff, "HEAD")
    # `git diff HEAD` never lists untracked files, so a brand-new file would be skipped.
    untracked = ["ls-files", "--others", "--exclude-standard", "-z"]
    return changed | _git_listed_paths(git_bin, root, untracked, "HEAD")


_NO_FILES_WARNING = (
    "Hiçbir dosya taranmadı: hedeflerde taranabilir dosya kalmadı (dil, exclude, "
    "vendor/test hariç tutma veya --changed-only/--baseline filtreleri)."
)


@dataclass(frozen=True)
class _TargetFilters:
    """Per-file filters; `skip_reason` says why a file is dropped (None when it is kept)."""

    allowed_exts: frozenset[str]
    exclude_patterns: list[str]
    test_patterns: list[str]
    git_filter: set[Path] | None

    def skip_reason(self, path: Path, rel_posix: str, apply_tests: bool) -> str | None:
        if path.suffix.lower() not in self.allowed_exts:
            shown = f"'{path.suffix}'" if path.suffix else "uzantısız"
            return f"desteklenmeyen dosya türü ({shown})"
        pattern = _matching_pattern(rel_posix, self.exclude_patterns)
        if pattern is not None:
            return f"hariç tutma kalıbıyla eşleşti ('{pattern}')"
        if apply_tests:
            pattern = _matching_pattern(rel_posix, self.test_patterns)
            if pattern is not None:
                return f"test dosyası hariç tutma kalıbıyla eşleşti ('{pattern}')"
        if self.git_filter is not None and path not in self.git_filter:
            return "git diff'te değişmemiş (--changed-only/--baseline)"
        return None


def _size_problem(path: Path, rel_posix: str, max_file_size_kb: int) -> str | None:
    """Warning text when `path` cannot be stat'ed or exceeds the size limit, else None."""
    try:
        size = path.stat().st_size
    except OSError as exc:
        return f"{rel_posix}: dosya okunamadı ({exc}), atlandı"
    if size > max_file_size_kb * 1024:
        return f"{rel_posix}: dosya {max_file_size_kb} KB sınırını aştı, atlandı"
    return None


def _select_files(
    candidates: dict[Path, bool],
    explicit_files: set[Path],
    *,
    root: Path,
    filters: _TargetFilters,
    max_file_size_kb: int,
    warnings: list[str],
) -> list[Path]:
    """Apply the filters and size limit to `candidates`; warn about explicitly named drops."""
    selected: list[Path] = []
    # Sorted so the warning order does not depend on the order the targets were given in.
    for path, apply_tests in sorted(candidates.items()):
        rel_posix = path.relative_to(root).as_posix()
        reason = filters.skip_reason(path, rel_posix, apply_tests)
        if reason is not None:
            # Files found inside a directory are filtered quietly (noise), but a file the user
            # named must not vanish without a trace: CI would go green having scanned nothing.
            if path in explicit_files:
                warnings.append(f"{rel_posix}: {reason}, atlandı")
            continue
        problem = _size_problem(path, rel_posix, max_file_size_kb)
        if problem is not None:
            warnings.append(problem)
            continue
        selected.append(path)
    return selected


def resolve_targets(
    targets: list[str],
    *,
    workspace_root: Path | None = None,
    languages: list[str] | None = None,
    exclude: list[str] | None = None,
    exclude_tests: bool = False,
    exclude_vendor: bool = False,
    max_file_size_kb: int = 512,
    changed_only: bool = False,
    baseline: str | None = None,
) -> TargetResolution:
    """Resolve and validate target files within `workspace_root`."""
    root = (workspace_root or Path.cwd()).resolve()
    exclude_patterns = list(exclude or [])
    if exclude_vendor:
        exclude_patterns.extend(DEFAULT_VENDOR_EXCLUDES)
    test_patterns = list(DEFAULT_TEST_EXCLUDES) if exclude_tests else []
    filters = _TargetFilters(
        allowed_exts=_allowed_extensions(languages or ["python", "javascript", "typescript"]),
        exclude_patterns=exclude_patterns,
        test_patterns=test_patterns,
        git_filter=(
            _git_changed_files(root, baseline) if changed_only or baseline is not None else None
        ),
    )

    # Maps each candidate to whether default test excludes apply to it. Test excludes only
    # filter files *discovered* under a non-test target; explicitly named test files or
    # directories (e.g. `aegis scan tests/`) are always scanned.
    candidates: dict[Path, bool] = {}
    explicit_files: set[Path] = set()
    warnings: list[str] = []

    def _add_candidate(path: Path, apply_tests: bool) -> None:
        candidates[path] = candidates.get(path, True) and apply_tests

    for raw_target in targets:
        target_path = (
            (root / raw_target).resolve()
            if not Path(raw_target).is_absolute()
            else Path(raw_target).resolve()
        )
        try:
            target_path.relative_to(root)
        except ValueError as exc:
            raise TargetError(f"Hedef yol çalışma alanı dışına çıkamaz: {raw_target}") from exc

        if not target_path.exists():
            raise TargetError(f"Hedef yol bulunamadı: {raw_target}")

        if target_path.is_file():
            explicit_files.add(target_path)
            _add_candidate(target_path, apply_tests=False)
        elif target_path.is_dir():
            target_rel = target_path.relative_to(root).as_posix()
            apply_tests = bool(test_patterns) and not _is_excluded(target_rel, test_patterns)
            walk_patterns = exclude_patterns + (test_patterns if apply_tests else [])
            for dirpath, dirnames, filenames in os.walk(target_path, followlinks=False):
                dir_p = Path(dirpath)
                kept_dirs: list[str] = []
                for dname in sorted(dirnames):
                    sub = dir_p / dname
                    try:
                        sub_rel = sub.resolve().relative_to(root).as_posix()
                    except ValueError:
                        warnings.append(
                            f"{dname}: çalışma alanı dışına işaret eden symlink atlandı"
                        )
                        continue
                    if not _is_excluded(sub_rel, walk_patterns):
                        kept_dirs.append(dname)
                dirnames[:] = kept_dirs

                for fname in sorted(filenames):
                    child = dir_p / fname
                    try:
                        resolved_child = child.resolve()
                        resolved_child.relative_to(root)
                    except (OSError, ValueError):
                        warnings.append(
                            f"{fname}: çalışma alanı dışına işaret eden symlink atlandı"
                        )
                        continue
                    if resolved_child.is_file():
                        _add_candidate(resolved_child, apply_tests)

    resolved_files = _select_files(
        candidates,
        explicit_files,
        root=root,
        filters=filters,
        max_file_size_kb=max_file_size_kb,
        warnings=warnings,
    )
    if targets and not resolved_files:
        warnings.append(_NO_FILES_WARNING)
    return TargetResolution(root=root, files=resolved_files, warnings=warnings)
