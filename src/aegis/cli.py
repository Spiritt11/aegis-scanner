"""Typer CLI entrypoint for Aegis Scanner (API.md §1)."""

from __future__ import annotations

from datetime import date
from pathlib import Path
from typing import Annotated, NoReturn

import typer
from rich.console import Console

from aegis import __version__
from aegis.app import ScanRequest, TriageRequest, evaluate_fail_on, run_scan, run_triage
from aegis.app.report_output import ReportTarget, scan_report_target
from aegis.app.state import audit_dir_for, decision_store_for
from aegis.app.triage_batch import unreadable_source_warning
from aegis.config import apply_cli_overrides, load_config
from aegis.detection import SemgrepRunner, iter_rule_files
from aegis.domain.enums import FailOnThreshold, ReportFormat, Verdict
from aegis.domain.errors import AegisError, ConfigError, ScannerError
from aegis.persistence import AuditLog
from aegis.reporting import render_report

app = typer.Typer(
    name="aegis",
    help="Deterministik çekirdekli, AI destekli kod güvenlik tarayıcısı.",
    no_args_is_help=True,
)
rules_app = typer.Typer(help="Semgrep kural envanteri ve doğrulama.")
index_app = typer.Typer(help="ChromaDB karar indeksi yönetimi.")
audit_app = typer.Typer(help="JSONL audit log yönetimi.")
config_app = typer.Typer(help="Yapılandırma görüntüleme ve doğrulama.")

app.add_typer(rules_app, name="rules")
app.add_typer(index_app, name="index")
app.add_typer(audit_app, name="audit")
app.add_typer(config_app, name="config")


_JOBS_HELP = "LLM eşzamanlılık sınırı (1-32; varsayılan: triage.jobs)."
_BUDGET_USD_HELP = "USD bütçe sınırı (>= 0; 0 = sınırsız; varsayılan: budget.usd)."
_BUDGET_TOKENS_HELP = "Token bütçe sınırı (>= 0; 0 = sınırsız; varsayılan: budget.tokens)."
_AUDIT_DIR_HELP = (
    "Audit log dizini (varsayılan: kullanıcı durum dizininde bu deponun dizini, "
    "$XDG_STATE_HOME/aegis/repos/<anahtar>/audit)."
)


def _exit_with_error(exc: AegisError) -> NoReturn:
    """Print `exc` and exit non-zero: errors whose `exit_code` is 0 ("non-fatal" for scan) fail."""
    typer.echo(f"Hata: {exc.message}", err=True)
    raise typer.Exit(code=exc.exit_code or 1) from exc


def _warn_unreadable_sources(warnings: list[str]) -> None:
    """Say on stderr why findings stayed `unverified`: the report alone is easy to overlook.

    Only this one warning is repeated (never the other report warnings), also under `--quiet`
    (it is a warning, not progress), and never on stdout, which may carry the report itself.
    """
    warning = unreadable_source_warning(warnings)
    if warning is not None:
        typer.echo(f"Uyarı: {warning}", err=True)


@app.command()
def scan(
    paths: Annotated[
        list[str] | None, typer.Argument(help="Taranacak dosya veya dizinler.")
    ] = None,
    config_file: Annotated[Path | None, typer.Option("--config", help="aegis.toml yolu.")] = None,
    fmt: Annotated[ReportFormat | None, typer.Option("--format", help="Rapor formatı.")] = None,
    output: Annotated[Path | None, typer.Option("--output", help="Rapor çıktı dosyası.")] = None,
    fail_on: Annotated[
        FailOnThreshold, typer.Option("--fail-on", help="CI kapı eşiği.")
    ] = FailOnThreshold.NONE,
    no_llm: Annotated[bool, typer.Option("--no-llm", help="LLM triyajını atla.")] = False,
    offline: Annotated[bool, typer.Option("--offline", help="Tüm ağ çağrılarını kapat.")] = False,
    baseline: Annotated[str | None, typer.Option("--baseline", help="Git baseline ref.")] = None,
    changed_only: Annotated[
        bool, typer.Option("--changed-only", help="Yalnızca git diff dosyaları.")
    ] = False,
    rules: Annotated[Path | None, typer.Option("--rules", help="Ek Semgrep kural dizini.")] = None,
    jobs: Annotated[int | None, typer.Option("--jobs", help=_JOBS_HELP)] = None,
    budget_usd: Annotated[float | None, typer.Option("--budget-usd", help=_BUDGET_USD_HELP)] = None,
    budget_tokens: Annotated[
        int | None, typer.Option("--budget-tokens", help=_BUDGET_TOKENS_HELP)
    ] = None,
    no_cache: Annotated[bool, typer.Option("--no-cache", help="Audit önbelleğini atla.")] = False,
    exclude_tests: Annotated[
        bool | None,
        typer.Option(
            "--exclude-tests/--include-tests",
            help="Test dosyalarını ve dizinlerini hariç tut (varsayılan: hariç).",
        ),
    ] = None,
    exclude_vendor: Annotated[
        bool,
        typer.Option(
            "--exclude-vendor",
            help="Vendor, dist/build ve küçültülmüş (*.min.js) dosyaları hariç tut.",
        ),
    ] = False,
    lang: Annotated[
        str | None, typer.Option("--lang", help="Triyaj dili (en|tr; varsayılan: triage.lang).")
    ] = None,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Yalnızca rapor çıktısı.")] = False,
) -> None:
    """Verilen hedefleri tara ve rapor üret."""
    try:
        cfg = apply_cli_overrides(
            load_config(config_file),
            jobs=jobs,
            budget_usd=budget_usd,
            budget_tokens=budget_tokens,
            lang=lang,
        )
        targets = paths or cfg.scan.targets
        report_fmt = fmt or cfg.report.format
        # Checked before the scan: a destination the repository redirects must not cost an LLM run.
        report_target = scan_report_target(output, cfg, report_fmt, root=Path.cwd().resolve())
        req = ScanRequest(
            targets=targets,
            no_llm=no_llm,
            offline=offline,
            baseline=baseline,
            changed_only=changed_only,
            rules_dir=rules,
            no_cache=no_cache,
            exclude_tests=exclude_tests,
            exclude_vendor=exclude_vendor,
        )
        err_console = Console(stderr=True)
        progress_cb = None if quiet else (lambda msg: err_console.print(f"[dim]{msg}[/dim]"))
        result = run_scan(cfg, req, on_progress=progress_cb)
        rendered = render_report(
            result,
            report_fmt,
            include_false_positives=cfg.report.include_false_positives,
        )
        if report_target is not None:
            report_target.write(rendered)
            if not quiet:
                typer.echo(f"Rapor yazıldı: {report_target.path}")
        else:
            typer.echo(rendered)
        _warn_unreadable_sources(result.warnings)

        raise typer.Exit(code=evaluate_fail_on(result, fail_on))
    except AegisError as exc:
        typer.echo(f"Hata: {exc.message}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc


@app.command()
def triage(
    report: Annotated[Path, typer.Argument(help="Mevcut JSON rapor dosyası.")],
    config_file: Annotated[Path | None, typer.Option("--config", help="aegis.toml yolu.")] = None,
    fingerprint: Annotated[
        str | None, typer.Option("--fingerprint", help="Manuel karar verilecek bulgu.")
    ] = None,
    verdict: Annotated[
        Verdict | None, typer.Option("--verdict", help="true_positive|false_positive|uncertain")
    ] = None,
    rationale: Annotated[str, typer.Option("--rationale", help="Karar gerekçesi.")] = "",
    output: Annotated[Path | None, typer.Option("--output", help="Güncel JSON çıktısı.")] = None,
    jobs: Annotated[int | None, typer.Option("--jobs", help=_JOBS_HELP)] = None,
) -> None:
    """Mevcut JSON raporu üzerinde LLM triyajı veya manuel analist kararı uygula."""
    try:
        cfg = apply_cli_overrides(load_config(config_file), jobs=jobs)
        target = ReportTarget(output or report, Path.cwd().resolve())
        req = TriageRequest(
            report_path=report,
            fingerprint=fingerprint,
            verdict=verdict,
            rationale=rationale,
        )
        updated = run_triage(cfg, req)
        target.write(render_report(updated, ReportFormat.JSON))
        typer.echo(f"Triyaj güncellendi: {target.path}")
        if fingerprint is None:  # an analyst override triages nothing: an old warning is not news
            _warn_unreadable_sources(updated.warnings)
    except AegisError as exc:
        typer.echo(f"Hata: {exc.message}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc


@app.command()
def version() -> None:
    """Aegis ve Semgrep sürüm bilgilerini göster."""
    typer.echo(f"aegis {__version__}")
    try:
        sg_ver = SemgrepRunner().get_version()
        typer.echo(f"semgrep {sg_ver}")
    except ScannerError as exc:
        typer.echo(f"semgrep: kurulu değil ({exc.message})")


@config_app.command("validate")
def config_validate(
    config_file: Annotated[Path | None, typer.Option("--config", help="aegis.toml yolu.")] = None,
) -> None:
    """Yapılandırma dosyasını ve ortam değişkenlerini doğrula."""
    try:
        load_config(config_file)
        typer.echo("Yapılandırma geçerli.")
    except AegisError as exc:
        typer.echo(f"Hata: {exc.message}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc


@config_app.command("show")
def config_show(
    config_file: Annotated[Path | None, typer.Option("--config", help="aegis.toml yolu.")] = None,
) -> None:
    """Etkin yapılandırmayı secret'lar olmadan göster."""
    try:
        cfg = load_config(config_file)
        typer.echo(cfg.model_dump_json(indent=2, by_alias=True))
    except AegisError as exc:
        typer.echo(f"Hata: {exc.message}", err=True)
        raise typer.Exit(code=exc.exit_code) from exc


@rules_app.command("list")
def rules_list(
    rules_dir: Annotated[Path, typer.Option("--rules", help="Kural dizini.")] = Path("rules"),
) -> None:
    """Repo özel Semgrep kurallarını listele."""
    if not rules_dir.exists():
        typer.echo(f"Özel kural dizini yok: {rules_dir}")
        return
    files = sorted(iter_rule_files(rules_dir))
    if not files:
        typer.echo("Özel kural dosyası bulunamadı.")
        return
    for f in files:
        typer.echo(str(f))


@rules_app.command("validate")
def rules_validate(
    rules_dir: Annotated[Path, typer.Option("--rules", help="Kural dizini.")] = Path("rules"),
    strict: Annotated[
        bool,
        typer.Option("--strict", help="Semgrep CLI (`--validate`) ile tam şema doğrulaması yap."),
    ] = False,
) -> None:
    """Repo özel Semgrep kural dosyalarının yapısını doğrula."""
    if not rules_dir.exists():
        typer.echo(f"Özel kural dizini yok: {rules_dir}", err=True)
        raise typer.Exit(code=2)
    files = sorted(iter_rule_files(rules_dir))
    if not files:
        typer.echo("Doğrulanacak kural dosyası bulunamadı.", err=True)
        raise typer.Exit(code=2)
    invalid = [f for f in files if "rules:" not in f.read_text(encoding="utf-8", errors="replace")]
    if invalid:
        for f in invalid:
            typer.echo(f"Geçersiz kural dosyası ('rules:' eksik): {f}", err=True)
        raise typer.Exit(code=2)
    if strict:
        try:
            SemgrepRunner().validate_rules(rules_dir)
        except ScannerError as exc:
            typer.echo(f"Hata: {exc.message}", err=True)
            raise typer.Exit(code=exc.exit_code) from exc
    typer.echo(f"{len(files)} kural dosyası doğrulandı.")


@index_app.command("stats")
def index_stats(
    config_file: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """ChromaDB karar indeksi istatistiklerini göster."""
    try:
        cfg = load_config(config_file)
        typer.echo(decision_store_for(cfg, Path.cwd().resolve()).stats())
    except AegisError as exc:
        _exit_with_error(exc)


@index_app.command("clear")
def index_clear(
    config_file: Annotated[Path | None, typer.Option("--config")] = None,
) -> None:
    """ChromaDB karar indeksini temizle (audit log korunur)."""
    try:
        cfg = load_config(config_file)
        if not cfg.store.enabled:
            typer.echo("ChromaDB deposu devre dışı (store.enabled=false); hiçbir şey silinmedi.")
            return
        decision_store_for(cfg, Path.cwd().resolve()).clear()
        typer.echo("ChromaDB indeksi temizlendi (audit log korundu).")
    except AegisError as exc:
        _exit_with_error(exc)


@index_app.command("rebuild")
def index_rebuild(
    config_file: Annotated[Path | None, typer.Option("--config")] = None,
    audit_dir: Annotated[Path | None, typer.Option("--audit-dir", help=_AUDIT_DIR_HELP)] = None,
) -> None:
    """Audit log'dan ChromaDB indeksini yeniden inşa et."""
    try:
        cfg = load_config(config_file)
        if not cfg.store.enabled:
            raise ConfigError(
                "ChromaDB deposu devre dışı (store.enabled=false); indeks yeniden inşa edilmedi."
            )
        root = Path.cwd().resolve()
        audit_dir = audit_dir or audit_dir_for(root)
        records = AuditLog(audit_dir).iter_records()
        count = decision_store_for(cfg, root).rebuild_from_audit(records)
        if count == 0:
            # The store keeps the existing index in this case; a "0 records" success would hide
            # a wrong `--audit-dir`.
            typer.echo(
                f"Uyarı: {audit_dir} içinde indekslenebilir audit kaydı bulunamadı; "
                "mevcut indeks değiştirilmedi.",
                err=True,
            )
            raise typer.Exit(code=2)
        typer.echo(f"İndeks yeniden inşa edildi: {count} kayıt.")
    except AegisError as exc:
        _exit_with_error(exc)


@audit_app.command("prune")
def audit_prune(
    before: Annotated[str, typer.Option("--before", help="YYYY-MM-DD öncesi dosyaları sil.")],
    audit_dir: Annotated[Path | None, typer.Option("--audit-dir", help=_AUDIT_DIR_HELP)] = None,
) -> None:
    """Belirtilen tarihten eski audit dosyalarını temizle."""
    try:
        cutoff = date.fromisoformat(before)
    except ValueError as exc:
        typer.echo(f"Geçersiz tarih (YYYY-MM-DD): {before}", err=True)
        raise typer.Exit(code=2) from exc
    try:
        target_dir = audit_dir or audit_dir_for(Path.cwd().resolve())
    except AegisError as exc:
        _exit_with_error(exc)
    removed = AuditLog(target_dir).prune(cutoff)
    typer.echo(f"Silinen audit dosyası: {removed}")


if __name__ == "__main__":
    app()
