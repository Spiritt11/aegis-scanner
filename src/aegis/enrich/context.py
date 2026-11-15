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
