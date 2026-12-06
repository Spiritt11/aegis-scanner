"""Report renderers (JSON, SARIF 2.1.0, and escaped Markdown)."""

from collections.abc import Callable
from functools import partial

from aegis.domain.enums import ReportFormat
from aegis.domain.models import ScanResult
from aegis.reporting.json_report import render_json
from aegis.reporting.markdown import render_markdown
from aegis.reporting.redaction import redact_result
from aegis.reporting.sarif import render_sarif


def render_report(
    result: ScanResult,
    fmt: ReportFormat,
    *,
    include_false_positives: bool = False,
) -> str:
    """Render `ScanResult` in the requested `ReportFormat`.

    This is the only place that redacts: every renderer receives the already-redacted copy and
    must not be called with raw scan data.
    """
    renderers: dict[ReportFormat, Callable[[ScanResult], str]] = {
        ReportFormat.JSON: render_json,
        ReportFormat.SARIF: render_sarif,
        ReportFormat.MD: partial(render_markdown, include_false_positives=include_false_positives),
    }
    return renderers[fmt](redact_result(result))


__all__ = [
    "redact_result",
    "render_json",
    "render_markdown",
    "render_report",
    "render_sarif",
]
