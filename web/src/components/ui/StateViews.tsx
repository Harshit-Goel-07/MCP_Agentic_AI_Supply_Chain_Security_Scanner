import React from "react";
import { Shield } from "lucide-react";

export function PageSkeleton({ rows = 4 }: { rows?: number }) {
  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 12 }} aria-busy="true">
      <div className="kpi-grid">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className="skeleton" style={{ height: 92 }} />
        ))}
      </div>
      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        {Array.from({ length: rows }).map((_, i) => (
          <div key={i} className="skeleton" style={{ height: 28 }} />
        ))}
      </div>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
  icon,
}: {
  title: string;
  description: string;
  action?: React.ReactNode;
  icon?: React.ReactNode;
}) {
  return (
    <div
      style={{
        textAlign: "center",
        padding: "36px 20px",
        border: "1px dashed var(--border-strong)",
        borderRadius: 12,
        background: "var(--surface-elevated)",
      }}
    >
      <div style={{ color: "var(--muted)", marginBottom: 10 }}>{icon || <Shield size={28} />}</div>
      <h3 style={{ margin: "0 0 6px", fontSize: 15 }}>{title}</h3>
      <p className="muted" style={{ maxWidth: 460, margin: "0 auto 14px", fontSize: 13 }}>
        {description}
      </p>
      {action}
    </div>
  );
}
