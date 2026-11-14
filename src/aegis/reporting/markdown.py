"""Markdown report renderer with strict untrusted-text escaping (API.md §3.3)."""

from __future__ import annotations

from aegis.domain.enums import Verdict
from aegis.domain.models import Finding, ScanResult


def escape_markdown(text: str) -> str:
    """Escape Markdown/HTML control characters from untrusted code or LLM output."""
    return (
        text.replace("\\", "\\\\")
        .replace("`", "\\`")
        .replace("|", "\\|")
        .replace("#", "\\#")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


def _format_finding_block(finding: Finding) -> list[str]:
    eff = finding.effective_severity().value.upper()
    loc = f"{finding.location.file}:{finding.location.start_line}"
    lines = [
        f"### [{eff}] {escape_markdown(finding.title)}",
        f"- **Kural:** `{escape_markdown(finding.rule_id)}`",
        f"- **Konum:** `{escape_markdown(loc)}`",
        f"- **CWE:** {escape_markdown(finding.cwe or '—')}",
        f"- **Triyaj:** `{finding.triage.status.value}`"
        + (
            f" (`{finding.triage.verdict.value}`, güven: {finding.triage.confidence:.2f})"
            if finding.triage.verdict and finding.triage.confidence is not None
            else ""
        ),
        f"- **Açıklama:** {escape_markdown(finding.message)}",
    ]
    if finding.triage.rationale:
        lines.append(f"- **Gerekçe:** {escape_markdown(finding.triage.rationale)}")
    if finding.triage.remediation:
        lines.append(f"- **Önerilen düzeltme:** {escape_markdown(finding.triage.remediation)}")
    lines.append("")
    return lines


def render_markdown(result: ScanResult, *, include_false_positives: bool = False) -> str:
    """Render `ScanResult` as human-readable Markdown."""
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
        f"| Medium / Low | {result.summary.by_severity.get('medium', 0)} / "
        f"{result.summary.by_severity.get('low', 0)} |",
        "",
    ]

    prioritized = [f for f in result.findings if f.triage.verdict is not Verdict.FALSE_POSITIVE]
    prioritized.sort(key=lambda f: (-f.effective_severity().rank, f.sort_key()))

    false_positives = [f for f in result.findings if f.triage.verdict is Verdict.FALSE_POSITIVE]

    out.append("## Öncelikli Bulgular")
    out.append("")
    if not prioritized:
        out.append("Öncelikli bulgu bulunamadı.")
        out.append("")
    else:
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
