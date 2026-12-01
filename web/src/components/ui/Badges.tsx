export function SeverityBadge({ severity }: { severity: string }) {
  const norm = (severity || "info").toLowerCase();
  const cls =
    norm === "critical" || norm === "high" || norm === "medium" || norm === "low"
      ? `sev-${norm}`
      : "sev-info";
  return <span className={`badge ${cls}`}>{norm}</span>;
}

export function StatusBadge({ status }: { status: string }) {
  const norm = (status || "").toLowerCase();
  let cls = "badge-neutral";
  if (["assessed", "succeeded", "connected", "active", "resolved", "complete"].includes(norm)) {
    cls = "badge-success";
  } else if (["awaiting_assessment", "queued", "running", "pending", "acknowledged", "degraded"].includes(norm)) {
    cls = "sev-high";
  } else if (["revoked", "failed", "disconnected", "error", "open"].includes(norm)) {
    cls = "sev-critical";
  } else if (norm === "suppressed") {
    cls = "badge-teal";
  }
  return <span className={`badge ${cls}`}>{status.replace(/_/g, " ")}</span>;
}
