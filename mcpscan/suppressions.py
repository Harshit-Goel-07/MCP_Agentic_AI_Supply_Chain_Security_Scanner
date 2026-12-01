"""Finding suppression with expiry and audit trail."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from mcpscan.models import Finding


@dataclass(frozen=True)
class SuppressionRule:
    """A time-bounded suppression targeting a stable finding ID or rule ID."""

    stable_id: str | None = None
    rule_id: str | None = None
    reason: str = ""
    expires_at: datetime | None = None

    def is_active(self, now: datetime | None = None) -> bool:
        if self.expires_at is None:
            return True
        ref = now or datetime.now(UTC)
        exp = (
            self.expires_at
            if self.expires_at.tzinfo is not None
            else self.expires_at.replace(tzinfo=UTC)
        )
        return exp > ref

    def matches(self, finding: Finding, now: datetime | None = None) -> bool:
        if not self.is_active(now):
            return False
        if self.stable_id and finding.stable_id() != self.stable_id:
            return False
        if self.rule_id and finding.rule_id != self.rule_id:
            return False
        return bool(self.stable_id or self.rule_id)


def apply_suppressions(
    findings: list[Finding],
    suppressions: list[SuppressionRule],
    *,
    now: datetime | None = None,
) -> tuple[list[Finding], list[Finding]]:
    """Split findings into (active_findings, suppressed_findings) using non-expired rules."""
    active: list[Finding] = []
    suppressed: list[Finding] = []
    ref = now or datetime.now(UTC)
    for f in findings:
        matched = next((s for s in suppressions if s.matches(f, now=ref)), None)
        if matched is not None:
            f.evidence["suppressed"] = True
            f.evidence["suppression_reason"] = matched.reason
            suppressed.append(f)
        else:
            active.append(f)
    return active, suppressed
