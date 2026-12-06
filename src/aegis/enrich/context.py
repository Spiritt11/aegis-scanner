"""Bounded source context extraction around a finding location."""

from __future__ import annotations

import json
import tomllib
from pathlib import Path

from aegis.domain.models import Location
from aegis.domain.redact import redact, redact_preserving_lines

# The manifests belong to the scanned repo (untrusted) and `runtime_info` goes into every LLM
# prompt, so its size is capped: a 2 MB `engines` string would otherwise ride along in each request.
_MAX_RUNTIME_INFO_CHARS = 1_000
_RUNTIME_INFO_TRUNCATED = " [truncated]"


def _declared_node_engines(pkg_json: Path) -> str:
    """Return `node-engines=(...)` from a `package.json`, or "" if it has no usable `engines`.

    Valid JSON of any other shape (`[]`, a string, a number, `null`) is ignored, and so is input
    nested deeply enough to raise `RecursionError`: neither may abort the scan.
    """
    try:
        data = json.loads(pkg_json.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError, RecursionError):
        return ""
    engines = data.get("engines") if isinstance(data, dict) else None
    if not isinstance(engines, dict):
        return ""
    engine_str = ", ".join(f"{k}={v}" for k, v in engines.items() if isinstance(v, str))
    return f"node-engines=({engine_str})" if engine_str else ""


def _clip_runtime_info(info: str) -> str:
    """Redact `info`, then cap it at `_MAX_RUNTIME_INFO_CHARS` including the truncation marker.

    Redacting first: cutting first could drop the tail of a secret and leave a fragment that no
    redaction pattern recognizes any more.
    """
    masked = redact(info)
    if len(masked) <= _MAX_RUNTIME_INFO_CHARS:
        return masked
    keep = _MAX_RUNTIME_INFO_CHARS - len(_RUNTIME_INFO_TRUNCATED)
    return masked[:keep] + _RUNTIME_INFO_TRUNCATED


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
        except (OSError, tomllib.TOMLDecodeError, RecursionError):
            pass

    pkg_json = root / "package.json"
    if pkg_json.is_file() and (engines := _declared_node_engines(pkg_json)):
        parts.append(engines)

    return _clip_runtime_info("; ".join(parts))


# Character budgets. Lines are limited by count (`max_lines`) *and* by length: one line of a
# minified bundle can be hundreds of kilobytes, which blew the LLM token budget (DVPWA online run,
# 2026-11-19: 9 vendored-JS findings left 6 findings unverified). A long line is cut to a window
# around the match column, so the flagged code stays visible; the window then shrinks around the
# finding until the whole context fits `_MAX_CONTEXT_CHARS`.
#
# Secrets: the file is redacted *before* any line is cut. Cutting first can remove the part a
# pattern needs (a token's `ghp_` prefix, a PEM `BEGIN` line) and leak the rest (PR #12 review).
_MAX_LINE_CHARS = 400
_MAX_CONTEXT_CHARS = 24_000
_CONTEXT_TRUNCATED = "[context truncated]"


def _char_index(raw_line: bytes, byte_col: int) -> int:
    """0-based character index for Semgrep's 1-based *byte* column, mapped on the raw bytes.

    Decoding the prefix with the same `errors="replace"` as the whole file keeps the index right
    for non-UTF-8 input too (one invalid byte is one U+FFFD character).
    """
    return len(raw_line[: max(0, byte_col - 1)].decode("utf-8", errors="replace"))


def _clip_line(text: str, center: int) -> str:
    """Return `text`, or a `_MAX_LINE_CHARS` window around index `center` with a marker."""
    if len(text) <= _MAX_LINE_CHARS:
        return text
    half = _MAX_LINE_CHARS // 2
    start = max(0, min(center - half, len(text) - _MAX_LINE_CHARS))
    window = text[start : start + _MAX_LINE_CHARS]
    return f"{window} [line truncated: {len(text)} chars]"


def _split_lines(content: str, *, trailing_newline: bool) -> list[str]:
    """Split on "\n" only, like Semgrep's line numbers (`str.splitlines` also splits on \x0c).

    `trailing_newline` comes from the *raw* file, so a redaction that ends at EOF (and appends
    the newlines it replaced) cannot shift the line count.
    """
    lines = [line.removesuffix("\r") for line in content.split("\n")]
    if trailing_newline and lines and lines[-1] == "":
        lines.pop()
    return lines


def extract_context(root: Path, location: Location, max_lines: int = 200) -> str:
    """Extract up to `max_lines` of redacted source code centered around `location`.

    The text is secret-redacted (line numbers preserved), long lines are clipped around the
    match, and the total is capped at `_MAX_CONTEXT_CHARS` (plus one truncation marker line).
    The start line of the finding is always kept. Returns an empty string if the file cannot be
    read or escapes `root`.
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
        data = target.read_bytes()
    except OSError:
        return ""
    content = data.decode("utf-8", errors="replace")

    ends_with_newline = content.endswith("\n")
    raw_lines = _split_lines(content, trailing_newline=ends_with_newline)
    redacted = redact_preserving_lines(content)
    lines = _split_lines(redacted, trailing_newline=ends_with_newline)
    if lines and lines[-1] == "" and len(lines) == len(raw_lines) + 1:
        lines.pop()  # a newline appended by a redaction that ended exactly at EOF
    if not lines or len(lines) != len(raw_lines):
        return ""

    total = len(lines)
    span = max(1, location.end_line - location.start_line + 1)
    pad = max(0, (max_lines - span) // 2)

    start_idx = max(0, location.start_line - 1 - pad)
    end_idx = min(total, start_idx + max_lines)
    if end_idx - start_idx < max_lines and start_idx > 0:
        start_idx = max(0, end_idx - max_lines)

    rows: dict[int, str] = {}
    for idx in range(start_idx, end_idx):
        center = 0
        if idx + 1 == location.start_line:
            # Map the byte column on the raw line, then measure that prefix after redaction.
            raw_bytes = data.split(b"\n")[idx] if idx < data.count(b"\n") + 1 else b""
            raw_prefix = raw_lines[idx][: _char_index(raw_bytes, location.start_col)]
            center = len(redact_preserving_lines(raw_prefix))
        rows[idx] = f"{idx + 1}: " + _clip_line(lines[idx], center)
    return "\n".join(_fit_window(rows, location, start_idx, end_idx))


def _fit_window(rows: dict[int, str], location: Location, start: int, end: int) -> list[str]:
    """Drop lines farthest from the finding (alternating sides) until the text fits the cap.

    If the finding's own lines are still too large, keep them from its start line on until the
    cap and end with a `_CONTEXT_TRUNCATED` marker line (no `N: ` prefix, so never evidence).
    """
    if start >= end:
        return []
    first = min(max(start, location.start_line - 1), end - 1)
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
    if size <= _MAX_CONTEXT_CHARS:
        return [rows[i] for i in range(start, end)]
    kept: list[str] = []
    used = 0
    for i in range(start, end):
        if kept and used + len(rows[i]) + 1 > _MAX_CONTEXT_CHARS:
            break
        kept.append(rows[i])
        used += len(rows[i]) + 1
    return [*kept, _CONTEXT_TRUNCATED]
