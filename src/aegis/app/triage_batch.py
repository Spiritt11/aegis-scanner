"""LLM triage of a batch of findings and the audit entries it leaves: shared by scan and triage.

`aegis scan` and `aegis triage` used to carry their own copy of this step, and the copies drifted:
a verdict written by `triage` lost its `remediation` and `severity_adjustment` once a later scan
read it back from the audit cache. Everything that turns a triaged finding into an `AuditRecord`
lives here, so a field added to the record is written by every path.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from aegis.app.state import ensure_state_dir
from aegis.config import AegisConfig
from aegis.domain.errors import EnrichmentError
from aegis.domain.models import Finding
from aegis.enrich import (
    BudgetGuard,
    LLMClient,
    TriageOutcome,
    extract_context,
    extract_project_runtime_info,
    has_usable_context,
    triage_finding,
    triage_prompt_version,
)
from aegis.persistence import AuditLog, AuditRecord, DecisionStore
from aegis.persistence.audit import utc_now_iso

AUDIT_EVENT_TRIAGE = "triage"
AUDIT_EVENT_ANALYST_OVERRIDE = "analyst_override"

# One report warning for the whole run: a root that does not hold the scanned files (`aegis triage
# report.json` from another directory) would otherwise only show up as one `unverified` per
# finding. Fixed text plus a count: no path and no code ever goes into it.
_UNREADABLE_SOURCE_WARNING_TEXT = (
    "bulgunun kaynak kodu okunamadı; bu bulgular doğrulanamadı (dosya taşınmış/silinmiş olabilir "
    "ya da komut tarama kökünden çalıştırılmamış)."
)
_UNREADABLE_SOURCE_WARNING = re.compile(rf"[0-9]+ {re.escape(_UNREADABLE_SOURCE_WARNING_TEXT)}")


def build_audit_record(
    finding: Finding,
    *,
    event: str,
    prompt_hash: str,
    tokens: int,
    cost_usd: float,
    schema_ok: bool,
    prompt_version: str = "",
) -> AuditRecord:
    """Audit entry for the verdict currently held by `finding`, with every field readers use."""
    verdict = finding.triage
    return AuditRecord(
        ts=utc_now_iso(),
        event=event,
        fingerprint=finding.fingerprint,
        rule_id=finding.rule_id,
        verdict=verdict.verdict.value if verdict.verdict else None,
        confidence=verdict.confidence,
        model_id=verdict.model_id,
        prompt_hash=prompt_hash,
        tokens=tokens,
        cost_usd=cost_usd,
        evidence=[{"kind": e.kind, "file": e.file, "lines": e.lines} for e in verdict.evidence],
        schema_ok=schema_ok,
        repo_id=finding.metadata.repo_id,
        file_path=finding.location.file,
        severity=finding.severity.value,
        cwe=finding.cwe,
        language=finding.language,
        semgrep_version=finding.metadata.semgrep_version,
        rationale=verdict.rationale,
        severity_adjustment=(
            verdict.severity_adjustment.value if verdict.severity_adjustment else None
        ),
        remediation=verdict.remediation,
        prompt_version=prompt_version,
        exposure=finding.exposure,
    )


def budget_from_config(config: AegisConfig) -> BudgetGuard:
    """Spend guard for one run, limited by `[budget]` (`--budget-*` flags are merged into it)."""
    return BudgetGuard(max_usd=config.budget.usd, max_tokens=config.budget.tokens)


@dataclass(frozen=True)
class TriageRun:
    """Settings and sinks for one triage pass (`warnings` is appended to, not copied).

    Language, concurrency and thresholds come from `config.triage` only: `config` is the single
    validated source (`aegis.toml`, environment, then `apply_cli_overrides`).
    """

    root: Path
    config: AegisConfig
    client: LLMClient
    budget: BudgetGuard
    audit_log: AuditLog
    store: DecisionStore
    warnings: list[str]
    on_progress: Callable[[str], None] | None = None

    @property
    def prompt_version(self) -> str:
        """Version of the prompt a verdict is cached under (cached per language)."""
        return triage_prompt_version(self.config.triage.lang)


def _similar_decisions(finding: Finding, run: TriageRun) -> list[str]:
    """Past decisions of the same repository for the prompt; a store failure only warns."""
    if not finding.metadata.repo_id:  # the store is isolated per repository: nothing to query
        return []
    try:
        return run.store.query_similar(
            f"{finding.rule_id} {finding.message}",
            repo_id=finding.metadata.repo_id,
            prompt_version=run.prompt_version,
        )
    except EnrichmentError as exc:
        warning = f"ChromaDB sorgusu atlandı: {exc.message}"
        if warning not in run.warnings:
            run.warnings.append(warning)
        return []


async def _triage_one(
    finding: Finding, run: TriageRun, runtime_info: str
) -> tuple[TriageOutcome, bool]:
    """Triage one finding; the flag says whether its source context could be read."""
    context = extract_context(
        run.root, finding.location, max_lines=run.config.triage.max_context_lines
    )
    # No context means no LLM call (`triage_finding` says `unverified`): skip the index query too.
    # `triage_finding` asks `has_usable_context` the same question about this very `context`, so
    # "no context" here is exactly its `unverified` outcome without a request; the unreadable-source
    # count cannot drift from the verdicts (`TriageOutcome` carries no flag for it to read instead).
    has_context = has_usable_context(context)
    similar = _similar_decisions(finding, run) if has_context else []
    outcome = await triage_finding(
        finding,
        context,
        client=run.client,
        budget=run.budget,
        min_confidence=run.config.triage.min_confidence,
        similar_decisions=similar,
        lang=run.config.triage.lang,
        runtime_info=runtime_info,
    )
    finding.triage = outcome.verdict
    return outcome, has_context


def unreadable_source_warning(warnings: list[str]) -> str | None:
    """The run's "source could not be read" warning (fixed text plus a count), if there is one."""
    return next((w for w in warnings if _UNREADABLE_SOURCE_WARNING.fullmatch(w)), None)


def note_unreadable_sources(warnings: list[str], count: int) -> None:
    """Keep exactly one warning about findings whose source could not be read (none for 0).

    A report triaged again (`aegis triage` on a scan report) still carries the warning of the
    earlier run; its count is stale once these findings were retried, so it is replaced. A run
    that finds nothing left to triage calls this with 0 to drop the stale warning.
    """
    warnings[:] = [w for w in warnings if not _UNREADABLE_SOURCE_WARNING.fullmatch(w)]
    if count:
        warnings.append(f"{count} {_UNREADABLE_SOURCE_WARNING_TEXT}")


def _record_verdict(finding: Finding, outcome: TriageOutcome, run: TriageRun) -> None:
    """Append the audit entry of a triaged finding; a failed write warns once and never raises.

    The directory was checked before the first request (`triage_and_record`), so a failure here is
    rare (disk full, the directory removed mid-run). The verdict is already on the finding and the
    tokens are spent: losing the cache entry must not lose the results of the whole run.
    """
    record = build_audit_record(
        finding,
        event=AUDIT_EVENT_TRIAGE,
        prompt_hash=outcome.prompt_hash,
        tokens=outcome.tokens_used,
        cost_usd=outcome.cost_usd,
        schema_ok=outcome.schema_ok,
        prompt_version=run.prompt_version,
    )
    try:
        run.audit_log.append(record)
    except OSError as exc:
        reason = exc.strerror or type(exc).__name__
        warning = (
            f"Audit kaydı yazılamadı ({reason}); bu çalıştırmanın kararları önbelleğe alınmadı."
        )
        if warning not in run.warnings:
            run.warnings.append(warning)


async def triage_and_record(findings: list[Finding], run: TriageRun) -> None:
    """Triage `findings` concurrently (at most `triage.jobs` at once) and audit every verdict.

    Raises `ConfigError` before any LLM request when the audit directory cannot be written.
    Findings whose source could not be read are `unverified` without a request; they are counted
    into one run warning (`run.warnings`) instead of leaving only one bare verdict per finding.
    """
    ensure_state_dir(run.audit_log.audit_dir)
    semaphore = asyncio.Semaphore(run.config.triage.jobs)
    runtime_info = extract_project_runtime_info(run.root)
    total = len(findings)
    completed = 0
    unreadable = 0

    async def _one(finding: Finding) -> None:
        nonlocal completed, unreadable
        async with semaphore:
            outcome, has_context = await _triage_one(finding, run, runtime_info)
            completed += 1
            if not has_context:
                unreadable += 1
            if run.on_progress is not None:
                run.on_progress(
                    f"Triyaj [{completed}/{total}]: "
                    f"{finding.location.file}:{finding.location.start_line} "
                    f"-> {finding.triage.status.value}"
                )
            _record_verdict(finding, outcome, run)

    await asyncio.gather(*(_one(f) for f in findings))
    note_unreadable_sources(run.warnings, unreadable)
