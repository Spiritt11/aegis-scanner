"""Report renderers (JSON, SARIF 2.1.0, and escaped Markdown)."""

from aegis.domain.enums import ReportFormat
from aegis.domain.models import ScanResult
from aegis.reporting.json_report import render_json
from aegis.reporting.markdown import render_markdown
from aegis.reporting.sarif import render_sarif


def render_report(
    result: ScanResult,
    fmt: ReportFormat,
    *,
    include_false_positives: bool = False,
) -> str:
    """Render `ScanResult` in the requested `ReportFormat`."""
    if fmt is ReportFormat.JSON:
        return render_json(result)
    if fmt is ReportFormat.SARIF:
        return render_sarif(result)
    return render_markdown(result, include_false_positives=include_false_positives)


__all__ = ["render_json", "render_markdown", "render_report", "render_sarif"]
