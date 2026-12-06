"""Normalize raw Semgrep JSON output into deterministic `Finding` objects."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from aegis.domain.enums import Severity
from aegis.domain.models import (
    EXPOSURE_FLAGGED_LINE,
    Evidence,
    Finding,
    FindingMetadata,
    Location,
    TriageVerdict,
    compute_fingerprint,
)

_SEMGREP_SEVERITY_MAP: dict[str, Severity] = {
    "CRITICAL": Severity.CRITICAL,
    "ERROR": Severity.HIGH,
    "HIGH": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "MEDIUM": Severity.MEDIUM,
    "INFO": Severity.LOW,
    "LOW": Severity.LOW,
}

_EXT_LANGUAGE_MAP: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".mts": "typescript",
    ".cts": "typescript",
}


# Semgrep registry rules that only warn an API needs a newer runtime (e.g. "the `encoding` argument
# to Popen is only available on Python 3.6+"). They are not security findings, but the registry
# ships them as ERROR, which made them top-priority HIGH findings. Requires the exact registry
# prefix *and* no CWE, so a security rule cannot borrow the downgrade by its name alone.
_COMPATIBILITY_RULE_PREFIX = "python.lang.compatibility."


def _is_runtime_compatibility_rule(rule_id: str, cwe: str | None) -> bool:
    return rule_id.startswith(_COMPATIBILITY_RULE_PREFIX) and cwe is None


_CWE_ID_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)
_BUNDLED_RULE_PREFIX = "aegis."

# Without `semgrep login` every result carries this text in `extra.lines` instead of the code. It
# is identical for all matches, so fingerprints depended only on rule, file and occurrence order,
# and one new finding at the top of a file shifted every later decision onto different code.
_LINES_PLACEHOLDER = "requires login"
# Bounds for a snippet rebuilt from the source file: a match can span a whole function, and one
# minified line can be hundreds of kilobytes (the line count alone does not bound the bytes).
_MAX_SNIPPET_LINES = 50
_MAX_SNIPPET_CHARS = 4_000


def _cwe_id(cwe: str | None) -> str | None:
    match = _CWE_ID_RE.search(cwe or "")
    return f"CWE-{match.group(1)}" if match else None


def _is_bundled(f: Finding) -> bool:
    return f.rule_id.startswith(_BUNDLED_RULE_PREFIX)


def _span(f: Finding) -> tuple[tuple[int, int], tuple[int, int]]:
    loc = f.location
    return (loc.start_line, loc.start_col), (loc.end_line, loc.end_col)


def _one_span_contains_the_other(a: Finding, b: Finding) -> bool:
    (a_start, a_end), (b_start, b_end) = _span(a), _span(b)
    return (a_start <= b_start and b_end <= a_end) or (b_start <= a_start and a_end <= b_end)


def _is_cross_rule_duplicate(a: Finding, b: Finding) -> bool:
    """True if a bundled and a registry rule report the same CWE for the same code span.

    Only a bundled `aegis.*` rule paired with a non-bundled rule is merged: that overlap comes from
    running both sets (`--config auto` + bundled rules). Two bundled rules (e.g. `eval-usage` and
    `exec-usage`) are deliberately separate, and registry rules keep their own behaviour. The
    match spans (line *and* column) must contain one another — the same call reported as a whole
    and as its argument — so separate calls on one line (`eval(a); exec(b)`) stay separate.
    """
    cwe = _cwe_id(a.cwe)
    return (
        cwe is not None
        and _is_bundled(a) != _is_bundled(b)
        and a.location.file == b.location.file
        and _cwe_id(b.cwe) == cwe
        and _one_span_contains_the_other(a, b)
    )


def _merge_cross_rule_duplicates(findings: list[Finding]) -> list[Finding]:
    """Keep one finding when a bundled and a registry rule report the same issue (see above).

    With `--config auto` plus Aegis's bundled rules, one `Popen(..., shell=True)` or
    `pickle.load` call was reported by both rule sets, doubling report noise and LLM calls. The
    kept finding is the more severe one, then the bundled rule, then the smaller rule id, so the
    result does not depend on Semgrep's output order. A merge never lowers severity.
    """

    def _preference(f: Finding) -> tuple[int, int, str, int, int, str]:
        return (
            -f.severity.rank,
            0 if _is_bundled(f) else 1,
            f.rule_id,
            f.location.start_line,
            f.location.start_col,
            f.fingerprint,
        )

    kept: list[Finding] = []
    for finding in sorted(findings, key=_preference):
        if not any(_is_cross_rule_duplicate(k, finding) for k in kept):
            kept.append(finding)
    return kept


def _relative_path(raw_path: str, root: Path) -> str:
    p = Path(raw_path)
    if p.is_absolute():
        try:
            return p.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return p.name
    return p.as_posix().removeprefix("./")


def _is_usable_snippet(lines: str) -> bool:
    """False for an empty `extra.lines` or Semgrep's login placeholder (case/space-insensitive)."""
    text = " ".join(lines.split()).casefold()
    return bool(text) and text != _LINES_PLACEHOLDER


def _read_source_lines(raw_path: str, root: Path) -> list[str] | None:
    """Lines of the file a result points at, or None if it escapes `root` or cannot be read.

    Semgrep runs with `cwd=root`, so `raw_path` is relative to it. The resolved target must stay
    inside `root`: a symlink or `..` in the scanned repo must not pull other files into reports.
    Lines split on "\n" only (like Semgrep's line numbers) and are not newline-translated.
    """
    try:
        resolved_root = root.resolve()
        target = (resolved_root / raw_path).resolve()
        target.relative_to(resolved_root)
        if not target.is_file():
            return None
        content = target.read_bytes().decode("utf-8", errors="replace")
    except (OSError, RuntimeError, ValueError):  # unreadable, symlink loop, outside root, NUL
        return None
    return [line.removesuffix("\r") for line in content.split("\n")]


def _snippet_from_source(
    raw_path: str,
    start_line: int,
    end_line: int,
    root: Path,
    source_cache: dict[str, list[str] | None],
) -> str | None:
    """Code of lines `start_line..end_line` read from disk, or None when unavailable.

    `source_cache` keeps each file's lines (or None) so a file with many findings is read once.
    """
    if raw_path not in source_cache:
        source_cache[raw_path] = _read_source_lines(raw_path, root)
    lines = source_cache[raw_path]
    if lines is None or not 1 <= start_line <= len(lines):
        return None
    last_line = min(max(end_line, start_line), start_line + _MAX_SNIPPET_LINES - 1)
    return "\n".join(lines[start_line - 1 : last_line]).strip()[:_MAX_SNIPPET_CHARS]


def _match_snippet(
    extra: dict[str, Any],
    raw_path: str,
    start_line: int,
    end_line: int,
    root: Path,
    source_cache: dict[str, list[str] | None],
) -> str:
    """Matched code: Semgrep's `extra.lines`, or the source lines when it is only a placeholder.

    If the source cannot be read, the reported text is kept unchanged (the previous behavior).
    """
    reported = str(extra.get("lines", "")).strip()
    if _is_usable_snippet(reported):
        return reported
    from_source = _snippet_from_source(raw_path, start_line, end_line, root, source_cache)
    return from_source or reported


def _extract_first_str(value: Any) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    if isinstance(value, list):
        for item in value:
            if isinstance(item, str) and item.strip():
                return item.strip()
    return None


def _map_severity(extra: dict[str, Any]) -> Severity:
    meta = extra.get("metadata")
    if isinstance(meta, dict):
        meta_sev = str(meta.get("severity", "")).upper()
        if meta_sev in _SEMGREP_SEVERITY_MAP:
            return _SEMGREP_SEVERITY_MAP[meta_sev]
    raw_sev = str(extra.get("severity", "WARNING")).upper()
    return _SEMGREP_SEVERITY_MAP.get(raw_sev, Severity.MEDIUM)


def normalize_semgrep_results(
    raw: dict[str, Any],
    *,
    semgrep_version: str,
    scanned_at: str,
    repo_id: str,
    root: Path,
) -> list[Finding]:
    """Convert Semgrep JSON `results` into deterministically sorted `Finding` list."""
    results = raw.get("results", [])
    if not isinstance(results, list):
        return []

    findings: list[Finding] = []
    fp_counts: dict[str, int] = {}
    source_cache: dict[str, list[str] | None] = {}
    for item in results:
        if not isinstance(item, dict):
            continue

        rule_id = str(item.get("check_id", "unknown.rule"))
        raw_path = str(item.get("path", ""))
        rel_file = _relative_path(raw_path, root)

        start = item.get("start") or {}
        end = item.get("end") or {}
        start_line = int(start.get("line", 1))
        end_line = int(end.get("line", start_line))
        start_col = int(start.get("col", 1))
        end_col = int(end.get("col", start_col))

        extra = item.get("extra") or {}
        if not isinstance(extra, dict):
            extra = {}

        message = str(extra.get("message", "")).strip() or rule_id
        snippet = _match_snippet(extra, raw_path, start_line, end_line, root, source_cache)
        first_line = snippet.splitlines()[0] if snippet else ""
        base_fp = compute_fingerprint(rule_id, rel_file, first_line)
        occ = fp_counts.get(base_fp, 0)
        fp_counts[base_fp] = occ + 1
        fingerprint = (
            base_fp
            if occ == 0
            else compute_fingerprint(rule_id, rel_file, first_line, occurrence=occ)
        )

        meta = extra.get("metadata")
        meta_dict = meta if isinstance(meta, dict) else {}
        cwe = _extract_first_str(meta_dict.get("cwe"))
        owasp = _extract_first_str(meta_dict.get("owasp"))
        exposure = (
            EXPOSURE_FLAGGED_LINE
            if meta_dict.get("aegis_exposure") == EXPOSURE_FLAGGED_LINE
            else None
        )
        title = str(meta_dict.get("shortDescription") or message.splitlines()[0])[:160]

        ext = Path(rel_file).suffix.lower()
        language = _EXT_LANGUAGE_MAP.get(ext, "unknown")

        line_range = f"{start_line}" if start_line == end_line else f"{start_line}-{end_line}"
        evidence = (Evidence(kind="match", file=rel_file, lines=line_range, snippet=snippet),)

        finding = Finding(
            fingerprint=fingerprint,
            rule_id=rule_id,
            title=title,
            severity=(
                Severity.INFO
                if _is_runtime_compatibility_rule(rule_id, cwe)
                else _map_severity(extra)
            ),
            cwe=cwe,
            exposure=exposure,
            owasp=owasp,
            language=language,
            location=Location(
                file=rel_file,
                start_line=start_line,
                end_line=end_line,
                start_col=start_col,
                end_col=end_col,
            ),
            evidence=evidence,
            message=message,
            triage=TriageVerdict.skipped(),
            metadata=FindingMetadata(
                semgrep_version=semgrep_version,
                scanned_at=scanned_at,
                repo_id=repo_id,
            ),
        )
        findings.append(finding)

    findings = _merge_cross_rule_duplicates(findings)
    findings.sort(key=lambda f: f.sort_key())
    return findings
