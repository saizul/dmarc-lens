"""dmarc-lens: read DMARC aggregate reports and decide what to fix."""

__version__ = "0.1.0"

from .analyze import Analysis, CustomSender, analyze
from .ingest import collect
from .parse import Report, ReportError, UnsafeXMLError, parse_report

__all__ = [
    "Analysis",
    "CustomSender",
    "Report",
    "ReportError",
    "UnsafeXMLError",
    "__version__",
    "analyze",
    "collect",
    "load",
    "parse_report",
]


def load(paths: list[str]) -> tuple[list[Report], list[str]]:
    """Collect and parse every report under ``paths``; returns (reports, warnings)."""
    res = collect(paths)
    reports: list[Report] = []
    warnings = list(res.warnings)
    for blob in res.blobs:
        try:
            reports.append(parse_report(blob.data, blob.source))
        except ReportError as exc:
            warnings.append(f"{blob.source}: {exc}")
    return reports, warnings
