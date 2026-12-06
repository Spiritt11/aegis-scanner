"""Markdown report renderer with strict untrusted-text escaping (API.md §3.3).

Renderers expect a result already redacted by `aegis.reporting.render_report`.
"""

from __future__ import annotations

from aegis.domain.enums import TriageStatus, Verdict
from aegis.domain.models import Finding, ScanResult


def escape_markdown(text: str) -> str:
    """Escape Markdown/HTML control characters from untrusted code or LLM output."""
    return (
        text.replace("\\", "\\\\")
        .replace("`", "\\`")
        .replace("|", "\\|")
        .replace("#", "\\#")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _short_text(text: str, limit: int = 90) -> str:
    """Compact long single-line text for summary tables and headings."""
    clean = " ".join(text.split())
    if len(clean) <= limit:
        return clean
    return f"{clean[: limit - 1].rstrip()}…"


def _format_triage_badge(finding: Finding) -> str:
    status = finding.triage.status
    verdict = finding.triage.verdict
    conf = finding.triage.confidence
    conf_str = f", güven: {conf:.2f}" if conf is not None else ""
    if status is TriageStatus.SKIPPED:
        return "AI Atlandı"
    if status is TriageStatus.UNVERIFIED:
        return "Doğrulanamadı"
    if verdict is Verdict.TRUE_POSITIVE:
        return f"Gerçek Açık{conf_str}"
    if verdict is Verdict.FALSE_POSITIVE:
        return f"Yanlış Pozitif{conf_str}"
    if verdict is Verdict.UNCERTAIN:
        return f"Şüpheli{conf_str}"
    return status.value


def _short_rule(rule_id: str) -> str:
    parts = rule_id.split(".")
    return parts[-1] if parts else rule_id


def _format_finding_block(finding: Finding) -> list[str]:
    eff = finding.effective_severity().value.upper()
    loc = f"{finding.location.file}:{finding.location.start_line}"
    lines = [
        f"### [{eff}] {escape_markdown(_short_text(finding.title, 100))}",
        f"- **Konum:** `{escape_markdown(loc)}`",
        f"- **Kural:** `{escape_markdown(finding.rule_id)}`",
        f"- **CWE:** {escape_markdown(finding.cwe or '—')}",
        f"- **Durum:** {_format_triage_badge(finding)}",
        f"- **Açıklama:** {escape_markdown(_short_text(finding.message, 260))}",
    ]
    if finding.triage.rationale:
        lines.append(f"- **Gerekçe:** {escape_markdown(finding.triage.rationale)}")
    if finding.triage.remediation:
        lines.append(f"- **Önerilen düzeltme:** {escape_markdown(finding.triage.remediation)}")
    lines.append("")
    return lines


def render_markdown(result: ScanResult, *, include_false_positives: bool = False) -> str:
    """Render `ScanResult` as human-readable Markdown."""
    bv = result.summary.by_verdict
    # `summary.by_severity` has no `info` key (JSON schema); count it here so the rows add up.
    info_count = sum(1 for f in result.findings if f.is_informational())
    out: list[str] = [
        "# Aegis Scanner Raporu",
        "",
        "## Özet",
        "",
        "| Metrik | Değer |",
        "|---|---|",
        f"| Hedef | `{escape_markdown(result.run.target)}` |",
        f"| Mod | `{result.run.mode.value}` |",
        f"| Toplam Bulgu | {result.summary.total} |",
        f"| Critical / High | {result.summary.by_severity.get('critical', 0)} / "
        f"{result.summary.by_severity.get('high', 0)} |",
        f"| Medium / Low / Info | {result.summary.by_severity.get('medium', 0)} / "
        f"{result.summary.by_severity.get('low', 0)} / {info_count} |",
        f"| AI Triyaj (Gerçek / Şüpheli / Yanlış Pozitif) | "
        f"{bv.get('true_positive', 0)} / {bv.get('uncertain', 0)} / "
        f"{bv.get('false_positive', 0)} |",
        f"| Doğrulanamadı / Atlandı | {bv.get('unverified', 0)} / {bv.get('skipped', 0)} |",
        "",
    ]

    prioritized = [f for f in result.findings if not f.is_suppressed() and not f.is_informational()]
    prioritized.sort(key=lambda f: (-f.effective_severity().rank, f.sort_key()))

    false_positives = [f for f in result.findings if f.is_suppressed() and not f.is_informational()]
    informational = [f for f in result.findings if f.is_informational()]

    out.append("## Öncelikli Bulgular")
    out.append("")
    if not prioritized:
        out.append("Öncelikli bulgu bulunamadı.")
        out.append("")
    else:
        out.extend(
            [
                "| Önem | Konum | Kural | Durum |",
                "|---|---|---|---|",
            ]
        )
        for finding in prioritized:
            eff = finding.effective_severity().value.upper()
            loc = f"{finding.location.file}:{finding.location.start_line}"
            out.append(
                f"| **{eff}** | `{escape_markdown(loc)}` | "
                f"`{escape_markdown(_short_rule(finding.rule_id))}` | "
                f"{_format_triage_badge(finding)} |"
            )
        out.append("")
        for finding in prioritized:
            out.extend(_format_finding_block(finding))

    if false_positives:
        out.append("<details>")
        out.append(
            f"<summary>Yanlış Pozitif Olarak İşaretlenenler ({len(false_positives)})</summary>"
        )
        out.append("")
        if include_false_positives:
            for finding in false_positives:
                out.extend(_format_finding_block(finding))
        else:
            for finding in false_positives:
                loc = f"{finding.location.file}:{finding.location.start_line}"
                out.append(
                    f"- `{escape_markdown(finding.rule_id)}` @ `{escape_markdown(loc)}`: "
                    f"{escape_markdown(finding.triage.rationale or 'FP')}"
                )
            out.append("")
        out.append("</details>")
        out.append("")

    if informational:
        out.append("<details>")
        out.append(f"<summary>Bilgilendirme ({len(informational)})</summary>")
        out.append("")
        for finding in informational:
            loc = f"{finding.location.file}:{finding.location.start_line}"
            out.append(
                f"- `{escape_markdown(finding.rule_id)}` @ `{escape_markdown(loc)}`: "
                f"{escape_markdown(_short_text(finding.message))}"
            )
        out.append("")
        out.append("</details>")
        out.append("")

    if result.warnings:
        out.append("## Uyarılar")
        out.append("")
        for warn in result.warnings:
            out.append(f"- {escape_markdown(warn)}")
        out.append("")

    out.extend(
        [
            "## Çalıştırma Metadata",
            "",
            f"- **Araç:** {result.tool_name} {result.tool_version}",
            f"- **Semgrep:** {result.run.semgrep_version}",
            f"- **LLM Modeli:** {result.run.llm_model or '—'}",
            f"- **Başlangıç:** {result.run.started_at}",
            f"- **Süre:** {result.run.duration_ms} ms",
            f"- **Bütçe:** {result.run.budget.tokens_used} token / "
            f"${result.run.budget.cost_usd:.4f}",
            "",
        ]
    )
    return "\n".join(out)
