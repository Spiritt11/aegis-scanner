"""Append-only JSONL audit log (source of truth per DATABASE.md §4)."""

from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from aegis.domain.models import ANALYST_MODEL_ID


def recorded_confidence(raw: object) -> float | None:
    """Confidence read back from an audit record: absent, or a finite number in [0, 1].

    The audit file is plain text a user (or a repository) can edit, so the value is checked before
    it is used (a verdict cache, the Chroma index). Anything else raises `ValueError`: a string,
    a bool, NaN/inf, a number outside [0, 1], an integer too large for a float.
    """
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int | float):
        raise ValueError(f"audit confidence is not a number: {raw!r}")
    try:
        value = float(raw)
    except OverflowError as exc:  # an integer too large for a float
        raise ValueError("audit confidence is out of range") from exc
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise ValueError(f"audit confidence is not within [0, 1]: {value!r}")
    return value


def utc_now_iso() -> str:
    """Current UTC time as ISO-8601 with a `Z` suffix: the timestamp format of audit records."""
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True)
class AuditRecord:
    """Single immutable triage audit entry."""

    ts: str
    event: str
    fingerprint: str
    rule_id: str
    verdict: str | None
    confidence: float | None
    model_id: str | None
    prompt_hash: str
    tokens: int
    cost_usd: float
    evidence: list[dict[str, str]]
    schema_ok: bool
    repo_id: str = ""
    file_path: str = ""
    severity: str = ""
    cwe: str | None = None
    language: str = ""
    semgrep_version: str = ""
    rationale: str = ""
    severity_adjustment: str | None = None
    remediation: str = ""
    prompt_version: str = ""
    # Rule metadata `aegis_exposure` at triage time: a verdict accepted under it must not be
    # reused once the rule stops declaring it (a YAML-only change keeps the fingerprint).
    exposure: str | None = None


class AuditLog:
    """Append-only JSONL audit log manager for one directory.

    The directory is always chosen by the caller (`aegis.app.state.audit_dir_for`): the default
    lives in the per-user state directory, never inside the scanned repository, because the log
    is also the verdict cache and a repository must not be able to plant it.
    """

    def __init__(self, audit_dir: Path) -> None:
        self._dir = audit_dir

    @property
    def audit_dir(self) -> Path:
        return self._dir

    def append(self, record: AuditRecord) -> Path:
        """Append one JSONL record to today's UTC audit file."""
        self._dir.mkdir(parents=True, exist_ok=True)
        day = datetime.now(UTC).strftime("%Y-%m-%d")
        target = self._dir / f"{day}.jsonl"
        line = json.dumps(asdict(record), ensure_ascii=False)
        with target.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return target

    def iter_records(self) -> list[dict[str, Any]]:
        """Read all valid JSONL records across all audit files."""
        if not self._dir.exists():
            return []
        records: list[dict[str, Any]] = []
        for path in sorted(self._dir.glob("*.jsonl")):
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for line in text.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    item = json.loads(line)
                except (json.JSONDecodeError, RecursionError):
                    # A corrupt line, or one nested deeper than the parser allows, is skipped.
                    continue
                if isinstance(item, dict):
                    records.append(item)
        return records

    def latest_verified_by_fingerprint(
        self, *, model_id: str | None = None, prompt_version: str | None = None
    ) -> dict[str, dict[str, Any]]:
        """Return reusable LLM verdicts: the latest schema-valid record per fingerprint, if it
        is `true_positive`/`false_positive`.

        - Only the *latest* schema-valid LLM record counts, so a newer `uncertain` verdict
          (e.g. from a `--no-cache` rerun) invalidates an older confirmed one.
        - When `prompt_version` is given, records produced under another triage prompt/policy
          (including legacy records without the field) are ignored.
        - Analyst overrides (`model_id == ANALYST_MODEL_ID`) are intentionally excluded from
          automatic cache reuse, so a planted audit file (e.g. a directory handed over with
          `--audit-dir`) cannot silently suppress high/critical findings.
        """
        latest: dict[str, dict[str, Any]] = {}
        for rec in self.iter_records():
            if not rec.get("schema_ok"):
                continue
            rec_model = rec.get("model_id")
            if rec_model == ANALYST_MODEL_ID:
                continue
            if model_id is not None and rec_model != model_id:
                continue
            if prompt_version is not None and rec.get("prompt_version", "") != prompt_version:
                continue
            fp = rec.get("fingerprint")
            if isinstance(fp, str) and fp:
                latest[fp] = rec
        return {
            fp: rec
            for fp, rec in latest.items()
            if rec.get("verdict") in ("true_positive", "false_positive")
        }

    def prune(self, before_date: date) -> int:
        """Delete audit files strictly older than `before_date`. Returns deleted file count."""
        if not self._dir.exists():
            return 0
        removed = 0
        for path in sorted(self._dir.glob("*.jsonl")):
            try:
                file_date = date.fromisoformat(path.stem)
            except ValueError:
                continue
            if file_date < before_date:
                path.unlink(missing_ok=True)
                removed += 1
        return removed
