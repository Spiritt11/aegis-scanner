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


def _is_excluded(rel_posix: str, exclude_patterns: list[str]) -> bool:
    for pattern in exclude_patterns:
        if fnmatch.fnmatch(rel_posix, pattern) or fnmatch.fnmatch(f"/{rel_posix}", pattern):
            return True
        parts = rel_posix.split("/")
        if any(fnmatch.fnmatch(part, pattern.strip("/")) for part in parts):
            return True
    return False


def _git_changed_files(root: Path, baseline: str | None) -> set[Path] | None:
    git_bin = shutil.which("git")
    if git_bin is None:
        raise TargetError("git komutu bulunamadı.")
    if baseline is None:
        args = [git_bin, "-C", str(root), "diff", "--name-only", "--relative", "HEAD"]
    else:
        args = [
            git_bin,
            "-C",
            str(root),
            "diff",
            "--name-only",
            "--relative",
            f"{baseline}...HEAD",
        ]
    try:
        proc = subprocess.run(  # noqa: S603
            args,
            shell=False,
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise TargetError(f"Git diff çalıştırılamadı: {exc}") from exc

    if proc.returncode != 0:
        stderr = proc.stderr.strip() or "bilinmeyen git hatası"
        raise TargetError(f"Git baseline/diff çözümlenemedi ({baseline or 'HEAD'}): {stderr}")

    changed: set[Path] = set()
    for line in proc.stdout.splitlines():
        line = line.strip()
        if line:
            changed.add((root / line).resolve())
    return changed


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
    allowed_exts = _allowed_extensions(languages or ["python", "javascript", "typescript"])
    exclude_patterns = list(exclude or [])
    if exclude_vendor:
        exclude_patterns.extend(DEFAULT_VENDOR_EXCLUDES)
    test_patterns = list(DEFAULT_TEST_EXCLUDES) if exclude_tests else []
    max_bytes = max_file_size_kb * 1024

    git_filter: set[Path] | None = None
    if changed_only or baseline is not None:
        git_filter = _git_changed_files(root, baseline)

    # Maps each candidate to whether default test excludes apply to it. Test excludes only
    # filter files *discovered* under a non-test target; explicitly named test files or
    # directories (e.g. `aegis scan tests/`) are always scanned.
    candidates: dict[Path, bool] = {}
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

    resolved_files: list[Path] = []

    for path, apply_tests in candidates.items():
        if path.suffix.lower() not in allowed_exts:
            continue

        rel_posix = path.relative_to(root).as_posix()
        if _is_excluded(rel_posix, exclude_patterns):
            continue
        if apply_tests and _is_excluded(rel_posix, test_patterns):
            continue

        if git_filter is not None and path not in git_filter:
            continue

        try:
            size = path.stat().st_size
        except OSError as exc:
            warnings.append(f"{rel_posix}: dosya okunamadı ({exc}), atlandı")
            continue

        if size > max_bytes:
            warnings.append(f"{rel_posix}: dosya {max_file_size_kb} KB sınırını aştı, atlandı")
            continue

        resolved_files.append(path)

    resolved_files.sort()
    return TargetResolution(root=root, files=resolved_files, warnings=warnings)
