"""End-to-end scan pipeline orchestrating detection, enrichment, and persistence."""

from __future__ import annotations

import asyncio
import math
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis import __version__
from aegis.config import AegisConfig
from aegis.detection import (
    DetectionBackend,
    SemgrepRunner,
    compute_repo_id,
    normalize_semgrep_results,
    resolve_targets,
)
from aegis.domain.enums import (
    FailOnThreshold,
    ScanMode,
    Severity,
    SeverityAdjustment,
    TriageStatus,
    Verdict,
)
from aegis.domain.errors import ConfigError, EnrichmentError, ScannerError
from aegis.domain.models import (
    Evidence,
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
    extract_project_runtime_info,
    triage_finding,
    triage_prompt_version,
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
    no_cache: bool = False
    lang: str | None = None
    exclude_tests: bool | None = None
    exclude_vendor: bool = False


def evaluate_fail_on(result: ScanResult, threshold: FailOnThreshold) -> int:
    """Return exit code 1 if any active finding meets or exceeds `threshold`, else 0."""
    min_rank = threshold.min_rank()
    if min_rank is None:
        return 0
    for finding in result.findings:
        if finding.is_suppressed():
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


_RULE_FILE_SUFFIXES = frozenset({".yml", ".yaml"})


def _has_rule_files(path: Path) -> bool:
    """Whether `path` is a Semgrep rule file or a directory holding at least one."""
    if path.is_file():
        return path.suffix in _RULE_FILE_SUFFIXES
    return any(p.is_file() and p.suffix in _RULE_FILE_SUFFIXES for p in path.rglob("*"))


def _resolve_rules_dir(explicit: Path | None, default: Path) -> Path | None:
    """Rules directory for the detector; `None` lets the detector pick registry/bundled rules.

    A path the user named with `--rules` must be usable: quietly scanning with other rules (or
    with none) would report a clean result for a rule set the user never asked for. Only the
    configured default directory is optional.
    """
    if explicit is None:
        return default if default.exists() else None
    if not explicit.exists():
        raise ConfigError(f"`--rules` dizini bulunamadı: {explicit}")
    if not _has_rule_files(explicit):
        raise ConfigError(
            f"`--rules` yolunda Semgrep kural dosyası (*.yml, *.yaml) yok: {explicit}"
        )
    return explicit


def _root_prefixes(root: Path) -> tuple[str, ...]:
    """`root` as Semgrep may print it (given and resolved form), with a trailing separator."""
    forms = {str(root).rstrip(os.sep), str(root.resolve()).rstrip(os.sep)}
    # A bare filesystem root (`/`) would strip every separator from the message.
    prefixes = {f"{f}{os.sep}" for f in forms if f}
    return tuple(sorted(prefixes, key=len, reverse=True))


def _relativize(message: str, prefixes: tuple[str, ...]) -> str:
    """Drop the absolute scan root from Semgrep messages (it leaks the local user's paths)."""
    for prefix in prefixes:
        message = message.replace(prefix, "")
    return message


def _cached_confidence(raw: object) -> float | None:
    """Confidence of a cached verdict: absent, or a finite number in [0, 1]."""
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, int | float):
        raise ValueError(f"cached confidence is not a number: {raw!r}")
    try:
        value = float(raw)
    except OverflowError as exc:  # an integer too large for a float
        raise ValueError("cached confidence is out of range") from exc
    if not math.isfinite(value) or not 0.0 <= value <= 1.0:
        raise ValueError(f"cached confidence is not within [0, 1]: {value!r}")
    return value


def _verdict_from_cache(rec: dict[str, Any]) -> TriageVerdict:
    """Rebuild a cached verdict from an audit record.

    The audit file is plain text a user (or a repository) can edit, so every field is validated;
    a record that is not a valid verdict raises `ValueError` (callers treat it as a cache miss).
    """
    adj_raw = rec.get("severity_adjustment")
    raw_ev = rec.get("evidence") or []
    if not isinstance(raw_ev, list):
        raise ValueError("cached evidence is not a list")
    evidence = tuple(
        Evidence(
            kind=str(e.get("kind", "match")),
            file=str(e.get("file", "")),
            lines=str(e.get("lines", "")),
        )
        for e in raw_ev
        if isinstance(e, dict)
    )
    return TriageVerdict(
        status=TriageStatus.TRIAGED,
        verdict=Verdict(str(rec.get("verdict"))),
        confidence=_cached_confidence(rec.get("confidence")),
        severity_adjustment=SeverityAdjustment(str(adj_raw)) if adj_raw else None,
        rationale=str(rec.get("rationale", "")),
        remediation=str(rec.get("remediation", "")),
        evidence=evidence,
        model_id=str(rec["model_id"]) if rec.get("model_id") else None,
        schema_ok=True,
    )


def _reuse_cached_verdicts(
    findings: list[Finding], cached_by_fingerprint: dict[str, dict[str, Any]]
) -> tuple[list[Finding], int]:
    """Attach reusable audit verdicts; return the findings still to triage and the hit count.

    A record that does not parse into a valid verdict is a cache miss, never a crash: one bad
    line in `.aegis/audit` must not abort the scan (the finding is simply triaged again).
    """
    pending: list[Finding] = []
    hits = 0
    for finding in findings:
        cached = cached_by_fingerprint.get(finding.fingerprint)
        # Reuse only a verdict made under the same rule exposure (see AuditRecord).
        if cached is None or cached.get("exposure") != finding.exposure:
            pending.append(finding)
            continue
        try:
            finding.triage = _verdict_from_cache(cached)
        except ValueError:
            pending.append(finding)
        else:
            hits += 1
    return pending, hits


async def _enrich_findings(
    findings: list[Finding],
    *,
    root: Path,
    config: AegisConfig,
    client: LLMClient,
    budget: BudgetGuard,
    jobs: int,
    lang: str,
    store: DecisionStore | None,
    audit_log: AuditLog,
    warnings: list[str],
    on_progress: Callable[[str], None] | None = None,
) -> None:
    sem = asyncio.Semaphore(max(1, jobs))
    runtime_info = extract_project_runtime_info(root)
    prompt_version = triage_prompt_version(lang)
    total = len(findings)
    completed = 0

    async def _process(finding: Finding) -> None:
        nonlocal completed
        async with sem:
            similar: list[str] = []
            if store is not None:
                try:
                    similar = store.query_similar(
                        f"{finding.rule_id} {finding.message}",
                        repo_id=finding.metadata.repo_id,
                        prompt_version=prompt_version,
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
                lang=lang,
                runtime_info=runtime_info,
            )
            finding.triage = outcome.verdict
            completed += 1
            if on_progress is not None:
                on_progress(
                    f"Triyaj [{completed}/{total}]: "
                    f"{finding.location.file}:{finding.location.start_line} "
                    f"-> {finding.triage.status.value}"
                )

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
                    severity_adjustment=(
                        outcome.verdict.severity_adjustment.value
                        if outcome.verdict.severity_adjustment
                        else None
                    ),
                    remediation=outcome.verdict.remediation,
                    prompt_version=prompt_version,
                    exposure=finding.exposure,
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
    on_progress: Callable[[str], None] | None = None,
) -> ScanResult:
    """Execute the full Aegis scan pipeline."""
    t0 = time.monotonic()
    started_at = scanned_at or datetime.now(UTC).isoformat().replace("+00:00", "Z")

    exclude_tests = (
        request.exclude_tests if request.exclude_tests is not None else config.scan.exclude_tests
    )
    resolution = resolve_targets(
        request.targets,
        workspace_root=request.workspace_root,
        languages=config.scan.languages,
        exclude=config.scan.exclude,
        exclude_tests=exclude_tests,
        exclude_vendor=request.exclude_vendor,
        max_file_size_kb=config.scan.max_file_size_kb,
        changed_only=request.changed_only,
        baseline=request.baseline,
    )
    warnings = [*config.config_warnings, *resolution.warnings]
    rules_dir = _resolve_rules_dir(request.rules_dir, resolution.root / config.scan.rules_dir)

    semgrep_allow_network = not request.offline and config.security.allow_network
    scanner = backend or SemgrepRunner(allow_network=semgrep_allow_network)
    semgrep_version = scanner.get_version()
    if on_progress is not None:
        on_progress(f"Semgrep ({semgrep_version}) taranıyor: {len(resolution.files)} dosya...")
    raw_output = scanner.scan(
        resolution.files,
        rules_dir=rules_dir,
        timeout_sec=config.scan.semgrep_timeout_sec,
        root=resolution.root,
    )
    root_prefixes = _root_prefixes(resolution.root)
    raw_errors = raw_output.get("errors")
    if isinstance(raw_errors, list) and raw_errors:
        fatal_messages: list[str] = []
        for err in raw_errors:
            if isinstance(err, dict):
                level = str(err.get("level", "error")).lower()
                msg = _relativize(
                    str(err.get("message") or err.get("short_msg") or err.get("type") or err),
                    root_prefixes,
                )
                if level in {"warn", "warning"}:
                    warnings.append(f"Semgrep uyarısı: {msg}")
                else:
                    fatal_messages.append(msg)
            else:
                fatal_messages.append(_relativize(str(err), root_prefixes))
        if fatal_messages:
            joined = "; ".join(fatal_messages[:3])
            raise ScannerError(f"Semgrep tarama hatası bildirdi: {joined}")

    repo_id = compute_repo_id(resolution.root)
    findings = normalize_semgrep_results(
        raw_output,
        semgrep_version=semgrep_version,
        scanned_at=started_at,
        repo_id=repo_id,
        root=resolution.root,
    )
    if on_progress is not None:
        on_progress(f"Semgrep tamamlandı: {len(findings)} bulgu bulundu.")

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
    # `info` findings stay `skipped`: triaging them only spends budget and rate limit. Filter
    # before building the client so an info-only scan never needs (or fails on) LLM credentials.
    triageable = [f for f in findings if not f.is_informational()]
    if run_llm and triageable:
        client = llm_client
        if client is None:
            try:
                client = build_llm_client(
                    config.triage.provider,
                    config.triage.model,
                    api_key=config.llm_api_key,
                    base_url=config.llm_base_url,
                    request_delay_sec=config.triage.request_delay_sec,
                )
            except EnrichmentError as exc:
                warnings.append(f"LLM istemcisi başlatılamadı: {exc.message}")
                for f in triageable:
                    f.triage = TriageVerdict.unverified(exc.message)
                client = None

        if client is not None:
            used_model = client.model_id
            active_store = store or DecisionStore(
                Path(config.store.path),
                enabled=config.store.enabled,
            )
            active_audit = audit_log or AuditLog(resolution.root / ".aegis" / "audit")

            lang = request.lang or config.triage.lang
            prompt_version = triage_prompt_version(lang)
            pending = triageable
            if not request.no_cache:
                cached_map = active_audit.latest_verified_by_fingerprint(
                    model_id=used_model, prompt_version=prompt_version
                )
                pending, cache_hits = _reuse_cached_verdicts(triageable, cached_map)
                if cache_hits and on_progress is not None:
                    on_progress(f"Önbellekten {cache_hits} bulgu geri getirildi.")

            if pending:
                jobs = request.jobs if request.jobs is not None else config.triage.jobs
                if on_progress is not None:
                    on_progress(
                        f"{len(pending)} bulgu LLM ({used_model}, jobs={jobs}) ile triyajlanıyor..."
                    )
                asyncio.run(
                    _enrich_findings(
                        pending,
                        root=resolution.root,
                        config=config,
                        client=client,
                        budget=budget,
                        jobs=jobs,
                        lang=lang,
                        store=active_store,
                        audit_log=active_audit,
                        warnings=warnings,
                        on_progress=on_progress,
                    )
                )
            try:
                active_store.upsert_findings(triageable, prompt_version=prompt_version)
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
