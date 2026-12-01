"""Explainable scan diff engine using stable finding IDs."""

from __future__ import annotations

from typing import Any

from mcpscan.models import Finding, ScanResult
from mcpscan.scanner import diff_scans


def _serialize_finding(f: Finding) -> dict[str, Any]:
    return {
        "stable_id": f.stable_id(),
        "rule_id": f.rule_id,
        "owasp_mcp_id": f.owasp_mcp_id,
        "severity": f.severity.value,
        "confidence": f.confidence,
        "server": f.server,
        "tool": f.tool,
        "title": f.title,
        "message": f.message,
    }


def explain_scan_diff(base: ScanResult, head: ScanResult) -> dict[str, Any]:
    """Compare two scans by stable finding IDs and explain new/resolved/unchanged/drift items."""
    base_map = {f.stable_id(): f for f in base.all_findings()}
    head_map = {f.stable_id(): f for f in head.all_findings()}

    new_ids = sorted(set(head_map) - set(base_map))
    resolved_ids = sorted(set(base_map) - set(head_map))
    unchanged_ids = sorted(set(base_map) & set(head_map))

    new_findings = [_serialize_finding(head_map[i]) for i in new_ids]
    resolved_findings = [_serialize_finding(base_map[i]) for i in resolved_ids]
    unchanged_findings = [_serialize_finding(head_map[i]) for i in unchanged_ids]
    drift_findings = [_serialize_finding(f) for f in diff_scans(base, head)]

    score_delta = head.risk_score - base.risk_score
    explanation = (
        f"Compared base scan (risk {base.risk_score}) to head scan (risk {head.risk_score}, "
        f"delta {score_delta:+d}): {len(new_findings)} new, {len(resolved_findings)} resolved, "
        f"{len(unchanged_findings)} unchanged, {len(drift_findings)} tool-drift findings."
    )
    return {
        "base_scan_id": base.scan_id,
        "head_scan_id": head.scan_id,
        "base_risk_score": base.risk_score,
        "head_risk_score": head.risk_score,
        "risk_score_delta": score_delta,
        "counts": {
            "new": len(new_findings),
            "resolved": len(resolved_findings),
            "unchanged": len(unchanged_findings),
            "drift": len(drift_findings),
        },
        "explanation": explanation,
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "unchanged_findings": unchanged_findings,
        "drift_findings": drift_findings,
    }
