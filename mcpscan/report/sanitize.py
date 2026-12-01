"""Report sanitization helpers (formula-injection & HTML-export hardening)."""

from __future__ import annotations

import csv
import io

from mcpscan.models import ScanResult

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_formula_cell(value: str) -> str:
    """Neutralize CSV/spreadsheet formula injection by prefixing dangerous leading characters."""
    if value and value[0] in _FORMULA_PREFIXES:
        return "'" + value
    return value


def to_safe_csv(result: ScanResult) -> str:
    """Export findings to CSV with formula-injection neutralization."""
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["stable_id", "severity", "rule_id", "owasp_mcp_id", "server", "tool", "title", "message"]
    )
    for f in result.all_findings():
        writer.writerow(
            [
                sanitize_formula_cell(f.stable_id()),
                sanitize_formula_cell(f.severity.value),
                sanitize_formula_cell(f.rule_id),
                sanitize_formula_cell(f.owasp_mcp_id or ""),
                sanitize_formula_cell(f.server or ""),
                sanitize_formula_cell(f.tool or ""),
                sanitize_formula_cell(f.title),
                sanitize_formula_cell(f.message),
            ]
        )
    return buf.getvalue()
