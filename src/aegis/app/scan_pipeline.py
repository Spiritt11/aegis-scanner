"""End-to-end scan pipeline orchestrating detection, enrichment, and persistence."""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from aegis import __version__
from aegis.config import AegisConfig
from aegis.detection import (
    DetectionBackend,
    SemgrepRunner,
    compute_repo_id,
    normalize_semgrep_results,
    resolve_targets,
)
from aegis.domain.enums import FailOnThreshold, ScanMode, Severity, TriageStatus, Verdict
from aegis.domain.errors import EnrichmentError
from aegis.domain.models import (
    Finding,
    RunMetadata,
    ScanResult,
    ScanSummary,
    TriageVerdict,
)
from aegis.enrich import (
    BudgetGuard,
    LLMClient,
    build_llm_client,
    extract_context,
    triage_finding,
)
from aegis.persistence import AuditLog, AuditRecord, DecisionStore


@dataclass(frozen=True)
class ScanRequest:
    """Parameters for a single scan execution."""

    targets: list[str]
    workspace_root: Path | None = None
    no_llm: bool = False
    offline: bool = False
    baseline: str | None = None
    changed_only: bool = False
    rules_dir: Path | None = None
    jobs: int | None = None
    budget_usd: float | None = None
    budget_tokens: int | None = None


def evaluate_fail_on(result: ScanResult, threshold: FailOnThreshold) -> int:
    """Return exit code 1 if any active finding meets or exceeds `threshold`, else 0."""
    min_rank = threshold.min_rank()
    if min_rank is None:
        return 0
    for finding in result.findings:
        if finding.triage.verdict is Verdict.FALSE_POSITIVE:
            continue
        if finding.effective_severity().rank >= min_rank:
            return 1
    return 0


def _build_summary(findings: list[Finding]) -> ScanSummary:
    by_sev = {s.value: 0 for s in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW)}
    by_verdict = {
        "true_positive": 0,
        "false_positive": 0,
        "uncertain": 0,
        "skipped": 0,
        "unverified": 0,
    }
    for f in findings:
        if f.severity.value in by_sev:
            by_sev[f.severity.value] += 1
        if f.triage.status is TriageStatus.SKIPPED:
            by_verdict["skipped"] += 1
        elif f.triage.status is TriageStatus.UNVERIFIED:
            by_verdict["unverified"] += 1
        elif f.triage.verdict is not None:
            by_verdict[f.triage.verdict.value] += 1

    return ScanSummary(total=len(findings), by_severity=by_sev, by_verdict=by_verdict)


async def _enrich_findings(
    findings: list[Finding],
    *,
    root: Path,
    config: AegisConfig,
    client: LLMClient,
    budget: BudgetGuard,
    jobs: int,
    store: DecisionStore | None,
    audit_log: AuditLog,
    warnings: list[str],
) -> None:
    sem = asyncio.Semaphore(max(1, jobs))

    async def _process(finding: Finding) -> None:
        async with sem:
            similar: list[str] = []
            if store is not None:
                try:
                    similar = store.query_similar(
                        f"{finding.rule_id} {finding.message}",
                        repo_id=finding.metadata.repo_id,
                    )
                except EnrichmentError as exc:
                    warn = f"ChromaDB sorgusu atlandı: {exc.message}"
                    if warn not in warnings:
                        warnings.append(warn)

            ctx = extract_context(
                root,
                finding.location,
                max_lines=config.triage.max_context_lines,
            )
            outcome = await triage_finding(
                finding,
                ctx,
                client=client,
                budget=budget,
                min_confidence=config.triage.min_confidence,
                similar_decisions=similar,
            )
            finding.triage = outcome.verdict

            audit_log.append(
                AuditRecord(
                    ts=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                    event="triage",
                    fingerprint=finding.fingerprint,
                    rule_id=finding.rule_id,
                    verdict=outcome.verdict.verdict.value if outcome.verdict.verdict else None,
                    confidence=outcome.verdict.confidence,
                    model_id=outcome.verdict.model_id,
                    prompt_hash=outcome.prompt_hash,
                    tokens=outcome.tokens_used,
                    cost_usd=outcome.cost_usd,
                    evidence=[
                        {"kind": e.kind, "file": e.file, "lines": e.lines}
                        for e in outcome.verdict.evidence
                    ],
                    schema_ok=outcome.schema_ok,
                    repo_id=finding.metadata.repo_id,
                    file_path=finding.location.file,
                    severity=finding.severity.value,
                    cwe=finding.cwe,
                    language=finding.language,
                    semgrep_version=finding.metadata.semgrep_version,
                    rationale=outcome.verdict.rationale,
                )
            )

    await asyncio.gather(*(_process(f) for f in findings))


def run_scan(
    config: AegisConfig,
    request: ScanRequest,
    *,
    backend: DetectionBackend | None = None,
    llm_client: LLMClient | None = None,
    store: DecisionStore | None = None,
    audit_log: AuditLog | None = None,
    scanned_at: str | None = None,
) -> ScanResult:
    """Execute the full Aegis scan pipeline."""
    t0 = time.monotonic()
    started_at = scanned_at or datetime.now(UTC).isoformat().replace("+00:00", "Z")

    resolution = resolve_targets(
        request.targets,
        workspace_root=request.workspace_root,
        languages=config.scan.languages,
        exclude=config.scan.exclude,
        max_file_size_kb=config.scan.max_file_size_kb,
        changed_only=request.changed_only,
        baseline=request.baseline,
    )
    warnings = list(resolution.warnings)

    scanner = backend or SemgrepRunner()
    semgrep_version = scanner.get_version()
    rules_dir = request.rules_dir or (resolution.root / config.scan.rules_dir)
    raw_output = scanner.scan(
        resolution.files,
        rules_dir=rules_dir if rules_dir.exists() else None,
        timeout_sec=config.scan.semgrep_timeout_sec,
    )

    repo_id = compute_repo_id(resolution.root)
    findings = normalize_semgrep_results(
        raw_output,
        semgrep_version=semgrep_version,
        scanned_at=started_at,
        repo_id=repo_id,
        root=resolution.root,
    )

    budget = BudgetGuard(
        max_usd=request.budget_usd if request.budget_usd is not None else config.budget.usd,
        max_tokens=(
            request.budget_tokens if request.budget_tokens is not None else config.budget.tokens
        ),
    )

    run_llm = True
    if request.offline:
        mode = ScanMode.OFFLINE
        run_llm = False
    elif request.no_llm or not config.triage.enabled:
        mode = ScanMode.NO_LLM
        run_llm = False
    elif not config.security.allow_network and llm_client is None:
        mode = ScanMode.OFFLINE
        run_llm = False
        warnings.append("Ağ erişimi kapalı (security.allow_network=false); LLM triyajı atlandı.")
    else:
        mode = ScanMode.ONLINE

    used_model: str | None = None
    if run_llm and findings:
        client = llm_client
        if client is None:
            try:
                client = build_llm_client(
                    config.triage.provider,
                    config.triage.model,
                    api_key=config.llm_api_key,
                    base_url=config.llm_base_url,
                )
            except EnrichmentError as exc:
                warnings.append(f"LLM istemcisi başlatılamadı: {exc.message}")
                for f in findings:
                    f.triage = TriageVerdict.unverified(exc.message)
                client = None

        if client is not None:
            used_model = client.model_id
            active_store = store or DecisionStore(
                Path(config.store.path),
                enabled=config.store.enabled,
            )
            active_audit = audit_log or AuditLog(resolution.root / ".aegis" / "audit")
            jobs = request.jobs if request.jobs is not None else config.triage.jobs
            asyncio.run(
                _enrich_findings(
                    findings,
                    root=resolution.root,
                    config=config,
                    client=client,
                    budget=budget,
                    jobs=jobs,
                    store=active_store,
                    audit_log=active_audit,
                    warnings=warnings,
                )
            )
            try:
                active_store.upsert_findings(findings)
            except EnrichmentError as exc:
                warnings.append(f"ChromaDB yazımı atlandı: {exc.message}")

    duration_ms = int((time.monotonic() - t0) * 1000)
    run_meta = RunMetadata(
        started_at=started_at,
        duration_ms=duration_ms,
        target=", ".join(request.targets),
        mode=mode,
        semgrep_version=semgrep_version,
        llm_model=used_model,
        budget=budget.summary(),
    )
    return ScanResult(
        tool_version=__version__,
        run=run_meta,
        summary=_build_summary(findings),
        findings=findings,
        warnings=warnings,
    )
