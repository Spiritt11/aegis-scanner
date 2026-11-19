"""Bounded source context extraction around a finding location."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from aegis.domain.models import Location


def extract_project_runtime_info(root: Path) -> str:
    """Read declared Python/Node runtime version constraints from `root` manifests."""
    parts: list[str] = []
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        try:
            data = tomllib.loads(pyproject.read_text(encoding="utf-8", errors="replace"))
            project = data.get("project")
            if isinstance(project, dict) and isinstance(project.get("requires-python"), str):
                parts.append(f"requires-python={project['requires-python']}")
        except (OSError, tomllib.TOMLDecodeError):
            pass

    pkg_json = root / "package.json"
    if pkg_json.is_file():
        try:
            data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
            engines = data.get("engines")
            if isinstance(engines, dict) and engines:
                engine_str = ", ".join(f"{k}={v}" for k, v in engines.items() if isinstance(v, str))
                if engine_str:
                    parts.append(f"node-engines=({engine_str})")
        except (OSError, ValueError):
            pass

    return "; ".join(parts)


# Character budgets. Lines are limited by count (`max_lines`) *and* by length: one line of a
# minified bundle can be hundreds of kilobytes, which blew the LLM token budget (DVPWA online run,
# 2026-11-19: 9 vendored-JS findings left 6 findings unverified). A long line is cut to a window
# around the match column, so the flagged code stays visible; the window then shrinks around the
# finding until the whole context fits `_MAX_CONTEXT_CHARS`.
_MAX_LINE_CHARS = 400
_MAX_CONTEXT_CHARS = 24_000


def _clip_line(text: str, center_col: int) -> str:
    """Return `text`, or a `_MAX_LINE_CHARS` window around `center_col` (1-based) with markers."""
    if len(text) <= _MAX_LINE_CHARS:
        return text
    half = _MAX_LINE_CHARS // 2
    start = max(0, min(center_col - 1 - half, len(text) - _MAX_LINE_CHARS))
    window = text[start : start + _MAX_LINE_CHARS]
    return f"{window} [satır kırpıldı: {len(text)} karakter]"


def extract_context(root: Path, location: Location, max_lines: int = 200) -> str:
    """Extract up to `max_lines` of source code centered around `location`.

    Long lines are clipped and the total is capped at `_MAX_CONTEXT_CHARS`; the flagged lines are
    always kept. Returns an empty string if the file cannot be read or escapes `root`.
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

    rows = {
        idx: f"{idx + 1}: "
        + _clip_line(lines[idx], location.start_col if idx + 1 == location.start_line else 1)
        for idx in range(start_idx, end_idx)
    }
    return "\n".join(_fit_window(rows, location, start_idx, end_idx))


def _fit_window(rows: dict[int, str], location: Location, start: int, end: int) -> list[str]:
    """Drop lines farthest from the finding (alternating sides) until the text fits the cap."""
    first = max(start, location.start_line - 1)
    last = min(end - 1, max(first, location.end_line - 1))
    size = sum(len(rows[i]) + 1 for i in range(start, end))
    while size > _MAX_CONTEXT_CHARS and (start < first or end - 1 > last):
        above, below = first - start, (end - 1) - last
        if above >= below and start < first:
            size -= len(rows[start]) + 1
            start += 1
        else:
            size -= len(rows[end - 1]) + 1
            end -= 1
    return [rows[i] for i in range(start, end)]
