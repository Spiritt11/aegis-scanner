"""Triage pipeline for existing JSON reports and analyst verdict overrides."""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from aegis.app.state import audit_dir_for, decision_store_for, ensure_state_dir
from aegis.app.triage_batch import (
    AUDIT_EVENT_ANALYST_OVERRIDE,
    TriageRun,
    budget_from_config,
    build_audit_record,
    note_unreadable_sources,
    triage_and_record,
)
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
from aegis.enrich import LLMClient, build_llm_client, redact
from aegis.persistence import AuditLog, DecisionStore


@dataclass(frozen=True)
class TriageRequest:
    """Parameters for `aegis triage` (`--jobs` lives in the config; see `ScanRequest`)."""

    report_path: Path
    workspace_root: Path | None = None
    fingerprint: str | None = None
    verdict: Verdict | None = None
    rationale: str = ""


def _loaded_warnings(raw: dict[str, Any], report_path: Path) -> list[str]:
    """The report's warnings; a hand-edited entry that is not text is dropped, not a crash later.

    The list is read before any LLM request, so a bad shape fails here (exit 2) rather than after
    tokens were spent; the warnings are matched and rendered as text further on.
    """
    raw_warnings = raw.get("warnings", [])
    if not isinstance(raw_warnings, list):
        raise ConfigError(f"Geçersiz rapor formatı (`warnings` bir liste olmalı): {report_path}")
    return [w for w in raw_warnings if isinstance(w, str)]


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
            warnings=_loaded_warnings(raw, report_path),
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


def _refresh_summary(result: ScanResult) -> ScanResult:
    """Recount the verdicts of `result` after triage changed them."""
    result.summary = ScanSummary(
        total=len(result.findings),
        by_severity=result.summary.by_severity,
        by_verdict=_recompute_verdict_summary(result.findings),
    )
    return result


def _apply_analyst_override(
    result: ScanResult,
    request: TriageRequest,
    *,
    root: Path,
    audit_log: AuditLog,
    store: DecisionStore,
) -> None:
    """Record the analyst's verdict for `request.fingerprint` on the report, audit log and index."""
    if request.verdict is None:
        raise ConfigError("`--fingerprint` ile birlikte `--verdict` belirtilmelidir.")
    matched = [f for f in result.findings if f.fingerprint == request.fingerprint]
    if not matched:
        raise TargetError(f"Bulgu bulunamadı: {request.fingerprint}")
    ensure_state_dir(audit_log.audit_dir)  # the decision must be recorded: fail before changing it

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
        record = build_audit_record(
            f,
            event=AUDIT_EVENT_ANALYST_OVERRIDE,
            prompt_hash="manual",
            tokens=0,
            cost_usd=0.0,
            schema_ok=True,
        )
        if not record.repo_id:  # a hand-edited report: key the record to this checkout instead
            record = replace(record, repo_id=compute_repo_id(root))
        audit_log.append(record)
    try:
        store.upsert_findings(matched)
    except EnrichmentError as exc:
        result.warnings.append(f"ChromaDB yazımı atlandı: {exc.message}")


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
    active_audit = audit_log or AuditLog(audit_dir_for(root))
    active_store = store or decision_store_for(config, root)

    if request.fingerprint is not None:
        _apply_analyst_override(
            result, request, root=root, audit_log=active_audit, store=active_store
        )
        return _refresh_summary(result)

    # Filter first: a report without triageable findings needs neither network nor a client.
    pending = [
        f
        for f in result.findings
        if f.triage.status is not TriageStatus.TRIAGED and not f.is_informational()
    ]
    if not pending:
        note_unreadable_sources(
            result.warnings, 0
        )  # nothing is left unverified: drop a stale count
        return _refresh_summary(result)

    if not config.security.allow_network and llm_client is None:
        raise ConfigError(
            "Ağ erişimi kapalı (security.allow_network=false). "
            "LLM triyajı için AEGIS_ALLOW_NETWORK=true ayarlayın."
        )

    run = TriageRun(
        root=root,
        config=config,
        client=llm_client or _build_client_or_config_error(config),
        budget=budget_from_config(config),
        audit_log=active_audit,
        store=active_store,
        warnings=result.warnings,
    )
    asyncio.run(triage_and_record(pending, run))
    try:
        active_store.upsert_findings(pending, prompt_version=run.prompt_version)
    except EnrichmentError as exc:
        result.warnings.append(f"ChromaDB yazımı atlandı: {exc.message}")
    return _refresh_summary(result)
