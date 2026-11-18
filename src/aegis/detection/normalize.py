"""Normalize raw Semgrep JSON output into deterministic `Finding` objects."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from aegis.domain.enums import Severity
from aegis.domain.models import (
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


def _relative_path(raw_path: str, root: Path) -> str:
    p = Path(raw_path)
    if p.is_absolute():
        try:
            return p.resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            return p.name
    return p.as_posix().lstrip("./")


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
    for item in results:
        if not isinstance(item, dict):
            continue

        rule_id = str(item.get("check_id", "unknown.rule"))
        rel_file = _relative_path(str(item.get("path", "")), root)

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
        snippet = str(extra.get("lines", "")).strip()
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

    findings.sort(key=lambda f: f.sort_key())
    return findings
