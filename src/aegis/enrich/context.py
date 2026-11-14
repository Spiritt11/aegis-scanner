"""Bounded source context extraction around a finding location."""

from __future__ import annotations

from pathlib import Path

from aegis.domain.models import Location


def extract_context(root: Path, location: Location, max_lines: int = 200) -> str:
    """Extract up to `max_lines` of source code centered around `location`.

    Returns an empty string if the file cannot be read or escapes `root`.
    """
    resolved_root = root.resolve()
    target = (resolved_root / location.file).resolve()
    try:
        target.relative_to(resolved_root)
    except ValueError:
        return ""

    if not target.is_file():
        return ""

    try:
        content = target.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""

    lines = content.splitlines()
    if not lines:
        return ""

    total = len(lines)
    span = max(1, location.end_line - location.start_line + 1)
    pad = max(0, (max_lines - span) // 2)

    start_idx = max(0, location.start_line - 1 - pad)
    end_idx = min(total, start_idx + max_lines)
    if end_idx - start_idx < max_lines and start_idx > 0:
        start_idx = max(0, end_idx - max_lines)

    numbered = [f"{idx + 1}: {lines[idx]}" for idx in range(start_idx, end_idx)]
    return "\n".join(numbered)
