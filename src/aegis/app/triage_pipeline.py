"""Triage pipeline for existing JSON reports and analyst verdict overrides."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from aegis.config import AegisConfig
from aegis.detection import compute_repo_id
from aegis.domain.enums import ScanMode, Severity, SeverityAdjustment, TriageStatus, Verdict
from aegis.domain.errors import ConfigError, EnrichmentError, TargetError
from aegis.domain.models import (
    ANALYST_MODEL_ID,
    EXPOSURE_FLAGGED_LINE,
    BudgetSummary,
    Evidence,
    Finding,
    FindingMetadata,
    Location,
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
    redact,
    triage_finding,
    triage_prompt_version,
)
from aegis.persistence import AuditLog, AuditRecord, DecisionStore


@dataclass(frozen=True)
class TriageRequest:
    """Parameters for `aegis triage`."""

    report_path: Path
    workspace_root: Path | None = None
    fingerprint: str | None = None
    verdict: Verdict | None = None
    rationale: str = ""
    jobs: int | None = None
    budget_usd: float | None = None
    budget_tokens: int | None = None


def _load_scan_result(report_path: Path) -> ScanResult:
    if not report_path.is_file():
        raise TargetError(f"Rapor dosyası bulunamadı: {report_path}")
    try:
        raw = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ConfigError(f"Rapor JSON okunamadı ({report_path}): {exc}") from exc

    if not isinstance(raw, dict) or str(raw.get("schema_version")) != "1":
        raise ConfigError(f"Desteklenmeyen rapor şeması: {report_path}")

    try:
        raw_findings = raw.get("findings")
        if not isinstance(raw_findings, list):
            raise ConfigError(f"Geçersiz rapor formatı (`findings` listesi yok): {report_path}")

        findings: list[Finding] = []
        for item in raw_findings:
            if not isinstance(item, dict):
                raise ConfigError(f"Geçersiz bulgu kaydı ({report_path})")
            loc_raw = item["location"]
            triage_raw = item["triage"]
            meta_raw = item["metadata"]
            adj_val = triage_raw.get("severity_adjustment")
            verdict_val = triage_raw.get("verdict")
            findings.append(
                Finding(
                    schema_version=str(item.get("schema_version", "1")),
                    fingerprint=str(item["fingerprint"]),
                    rule_id=str(item["rule_id"]),
                    title=str(item["title"]),
                    severity=Severity(item["severity"]),
                    cwe=item.get("cwe"),
                    owasp=item.get("owasp"),
                    exposure=(
                        EXPOSURE_FLAGGED_LINE
                        if item.get("exposure") == EXPOSURE_FLAGGED_LINE
                        else None
                    ),
                    language=str(item.get("language", "unknown")),
                    location=Location(
                        file=str(loc_raw["file"]),
                        start_line=int(loc_raw["start_line"]),
                        end_line=int(loc_raw["end_line"]),
                        start_col=int(loc_raw.get("start_col", 1)),
                        end_col=int(loc_raw.get("end_col", 1)),
                    ),
                    evidence=tuple(
                        Evidence(
                            kind=str(e["kind"]),
                            file=str(e["file"]),
                            lines=str(e["lines"]),
                            snippet=str(e.get("snippet", "")),
                        )
                        for e in item.get("evidence", [])
                    ),
                    message=str(item["message"]),
                    triage=TriageVerdict(
                        status=TriageStatus(triage_raw["status"]),
                        verdict=Verdict(verdict_val) if verdict_val else None,
                        confidence=triage_raw.get("confidence"),
                        severity_adjustment=SeverityAdjustment(adj_val) if adj_val else None,
                        rationale=str(triage_raw.get("rationale", "")),
                        remediation=str(triage_raw.get("remediation", "")),
                        model_id=triage_raw.get("model_id"),
                        schema_ok=triage_raw.get("schema_ok"),
                    ),
                    metadata=FindingMetadata(
                        semgrep_version=str(meta_raw["semgrep_version"]),
                        scanned_at=str(meta_raw["scanned_at"]),
                        repo_id=str(meta_raw["repo_id"]),
                        source=str(meta_raw.get("source", "semgrep")),
                    ),
                )
            )

        run_raw: dict[str, Any] = raw["run"]
        budget_raw: dict[str, Any] = run_raw.get("budget", {})
        summary_raw: dict[str, Any] = raw["summary"]
        return ScanResult(
            schema_version=str(raw.get("schema_version", "1")),
            tool_name=str(raw.get("tool", {}).get("name", "aegis")),
            tool_version=str(raw.get("tool", {}).get("version", "0.1.0")),
            run=RunMetadata(
                started_at=str(run_raw["started_at"]),
                duration_ms=int(run_raw["duration_ms"]),
                target=str(run_raw["target"]),
                mode=ScanMode(run_raw["mode"]),
                semgrep_version=str(run_raw["semgrep_version"]),
                llm_model=run_raw.get("llm_model"),
                budget=BudgetSummary(
                    tokens_used=int(budget_raw.get("tokens_used", 0)),
                    cost_usd=float(budget_raw.get("cost_usd", 0.0)),
                    exceeded=bool(budget_raw.get("exceeded", False)),
                ),
            ),
            summary=ScanSummary(
                total=int(summary_raw["total"]),
                by_severity=dict(summary_raw["by_severity"]),
                by_verdict=dict(summary_raw["by_verdict"]),
            ),
            findings=findings,
            warnings=list(raw.get("warnings", [])),
        )
    except (KeyError, TypeError, ValueError) as exc:
        raise ConfigError(f"Geçersiz rapor formatı ({report_path}): {exc}") from exc


def _recompute_verdict_summary(findings: list[Finding]) -> dict[str, int]:
    counts = {
        "true_positive": 0,
        "false_positive": 0,
        "uncertain": 0,
        "skipped": 0,
        "unverified": 0,
    }
    for f in findings:
        if f.triage.status is TriageStatus.SKIPPED:
            counts["skipped"] += 1
        elif f.triage.status is TriageStatus.UNVERIFIED:
            counts["unverified"] += 1
        elif f.triage.verdict is not None:
            counts[f.triage.verdict.value] += 1
    return counts


def _build_client_or_config_error(config: AegisConfig) -> LLMClient:
    """Build the configured LLM client; a setup failure here is a configuration error.

    `EnrichmentError` is "non-fatal" (exit 0) for `scan`, which can still emit its deterministic
    report. `aegis triage` has no other product than LLM verdicts, so a missing key must not look
    like success to CI: surface it as `ConfigError` (exit 2). The message carries no secret.
    """
    try:
        return build_llm_client(
            config.triage.provider,
            config.triage.model,
            api_key=config.llm_api_key,
            base_url=config.llm_base_url,
            request_delay_sec=config.triage.request_delay_sec,
        )
    except EnrichmentError as exc:
        raise ConfigError(f"LLM istemcisi başlatılamadı: {exc.message}") from exc


def run_triage(
    config: AegisConfig,
    request: TriageRequest,
    *,
    llm_client: LLMClient | None = None,
    store: DecisionStore | None = None,
    audit_log: AuditLog | None = None,
) -> ScanResult:
    """Apply analyst override or LLM triage to an existing JSON `ScanResult`."""
    result = _load_scan_result(request.report_path)
    root = (request.workspace_root or Path.cwd()).resolve()
    active_audit = audit_log or AuditLog(root / ".aegis" / "audit")
    active_store = store or DecisionStore(Path(config.store.path), enabled=config.store.enabled)

    if request.fingerprint is not None:
        if request.verdict is None:
            raise ConfigError("`--fingerprint` ile birlikte `--verdict` belirtilmelidir.")
        matched = [f for f in result.findings if f.fingerprint == request.fingerprint]
        if not matched:
            raise TargetError(f"Bulgu bulunamadı: {request.fingerprint}")

        safe_rationale = redact(request.rationale or "Analyst manual override")
        for f in matched:
            f.triage = TriageVerdict(
                status=TriageStatus.TRIAGED,
                verdict=request.verdict,
                confidence=1.0,
                severity_adjustment=SeverityAdjustment.KEEP,
                rationale=safe_rationale,
                model_id=ANALYST_MODEL_ID,
                schema_ok=True,
            )
            active_audit.append(
                AuditRecord(
                    ts=datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                    event="analyst_override",
                    fingerprint=f.fingerprint,
                    rule_id=f.rule_id,
                    verdict=request.verdict.value,
                    confidence=1.0,
                    model_id=ANALYST_MODEL_ID,
                    prompt_hash="manual",
                    tokens=0,
                    cost_usd=0.0,
                    evidence=[],
                    schema_ok=True,
                    repo_id=f.metadata.repo_id or compute_repo_id(root),
                    file_path=f.location.file,
                    severity=f.severity.value,
                    cwe=f.cwe,
                    language=f.language,
                    semgrep_version=f.metadata.semgrep_version,
                    rationale=safe_rationale,
                )
            )
        try:
            active_store.upsert_findings(matched)
        except EnrichmentError as exc:
            result.warnings.append(f"ChromaDB yazımı atlandı: {exc.message}")

        result.summary = ScanSummary(
            total=len(result.findings),
            by_severity=result.summary.by_severity,
            by_verdict=_recompute_verdict_summary(result.findings),
        )
        return result

    # Filter first: a report without triageable findings needs neither network nor a client.
    pending = [
        f
        for f in result.findings
        if f.triage.status is not TriageStatus.TRIAGED and not f.is_informational()
    ]
    if not pending:
        result.summary = ScanSummary(
            total=len(result.findings),
            by_severity=result.summary.by_severity,
            by_verdict=_recompute_verdict_summary(result.findings),
        )
        return result

    if not config.security.allow_network and llm_client is None:
        raise ConfigError(
            "Ağ erişimi kapalı (security.allow_network=false). "
            "LLM triyajı için AEGIS_ALLOW_NETWORK=true ayarlayın."
        )

    client = llm_client or _build_client_or_config_error(config)
    budget = BudgetGuard(
        max_usd=request.budget_usd if request.budget_usd is not None else config.budget.usd,
        max_tokens=(
            request.budget_tokens if request.budget_tokens is not None else config.budget.tokens
        ),
    )
    jobs = request.jobs if request.jobs is not None else config.triage.jobs
    lang = config.triage.lang
    prompt_version = triage_prompt_version(lang)

    async def _run() -> None:
        sem = asyncio.Semaphore(max(1, jobs))

        async def _one(finding: Finding) -> None:
            async with sem:
                ctx = extract_context(
                    root, finding.location, max_lines=config.triage.max_context_lines
                )
                outcome = await triage_finding(
                    finding,
                    ctx,
                    client=client,
                    budget=budget,
                    min_confidence=config.triage.min_confidence,
                    lang=lang,
                )
                finding.triage = outcome.verdict
                active_audit.append(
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
                        prompt_version=prompt_version,
                        exposure=finding.exposure,
                    )
                )

        await asyncio.gather(*(_one(f) for f in pending))

    if pending:
        asyncio.run(_run())
        try:
            active_store.upsert_findings(pending, prompt_version=prompt_version)
        except EnrichmentError as exc:
            result.warnings.append(f"ChromaDB yazımı atlandı: {exc.message}")

    result.summary = ScanSummary(
        total=len(result.findings),
        by_severity=result.summary.by_severity,
        by_verdict=_recompute_verdict_summary(result.findings),
    )
    return result
