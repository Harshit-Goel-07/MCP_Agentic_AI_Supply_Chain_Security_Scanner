import { useEffect, useState } from "react";
import { Cpu, Plus, RefreshCw, ShieldOff } from "lucide-react";
import { Link } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { StatusBadge } from "../components/ui/Badges";
import { ConfirmDialog } from "../components/ui/ConfirmDialog";
import { EmptyState, PageSkeleton } from "../components/ui/StateViews";
import { useToast } from "../components/ui/ToastContext";
import { useAuth } from "../context/AuthContext";

interface AgentItem {
  agent_id: string;
  name: string;
  platform: string;
  version: string;
  status: string;
  credential_prefix: string | null;
  discovered_server_count: number;
  last_heartbeat_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

function formatHealthIndicator(ag: AgentItem): { label: string; color: string } {
  if (ag.status === "revoked") return { label: "Revoked", color: "var(--critical)" };
  if (ag.status === "pending") return { label: "Awaiting enrollment", color: "var(--muted)" };
  if (!ag.last_heartbeat_at) return { label: "No heartbeat yet", color: "var(--high)" };
  const mins = Math.max(0, Math.round((Date.now() - new Date(ag.last_heartbeat_at).getTime()) / 60_000));
  if (ag.status === "disconnected" || mins > 5) {
    return { label: `Stale · ${mins}m ago`, color: "var(--high)" };
  }
  return { label: mins === 0 ? "Healthy · just now" : `Healthy · ${mins}m ago`, color: "var(--success)" };
}

export function ConnectedAgentsPage() {
  const { user } = useAuth();
  const { pushToast } = useToast();
  const [agents, setAgents] = useState<AgentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [revokeTarget, setRevokeTarget] = useState<AgentItem | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await apiRequest<{ items: AgentItem[] }>("/api/v1/agents");
      setAgents(res.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load agents.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [user?.org_id]);

  const confirmRevoke = async () => {
    if (!revokeTarget) return;
    try {
      await apiRequest(`/api/v1/agents/${revokeTarget.agent_id}/revoke`, { method: "POST" });
      pushToast(`Agent '${revokeTarget.name}' revoked.`, "success");
      setRevokeTarget(null);
      await load();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to revoke agent.", "error");
    }
  };

  if (loading && agents.length === 0) return <PageSkeleton rows={4} />;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Connected Agents</h1>
          <p className="page-desc">
            Manage least-privilege customer discovery agents, heartbeats, and rotating credentials.
          </p>
        </div>
        <div className="row">
          <button type="button" className="btn" onClick={() => void load()}>
            <RefreshCw size={14} /> Refresh
          </button>
          <Link to="/inventory/agents/enroll" className="btn btn-primary">
            <Plus size={14} /> Enroll New Agent
          </Link>
        </div>
      </div>

      {error && <div role="alert" className="alert alert-error">{error}</div>}

      <div className="card">
        {agents.length === 0 ? (
          <EmptyState
            title="No agents enrolled"
            description="Generate a short-lived enrollment token to connect a Windows, macOS, or Linux workstation agent."
            icon={<Cpu size={28} />}
            action={
              <Link to="/inventory/agents/enroll" className="btn btn-primary">
                Enroll First Agent
              </Link>
            }
          />
        ) : (
          <>
            <div className="table-wrap desktop-only-table">
              <table>
                <thead>
                  <tr>
                    <th>Agent</th>
                    <th>Health</th>
                    <th>Platform / Version</th>
                    <th>Credential</th>
                    <th>Servers</th>
                    <th>Last Heartbeat</th>
                    <th>Enrolled</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {agents.map((ag) => {
                    const health = formatHealthIndicator(ag);
                    return (
                      <tr key={ag.agent_id}>
                        <td>
                          <div style={{ fontWeight: 600 }}>{ag.name}</div>
                          <div className="muted mono" style={{ fontSize: 11.5 }}>{ag.agent_id.slice(0, 8)}</div>
                        </td>
                        <td>
                          <StatusBadge status={ag.status} />
                          <div style={{ fontSize: 11.5, color: health.color, marginTop: 2 }}>{health.label}</div>
                        </td>
                        <td>
                          <div>{ag.platform}</div>
                          <div className="muted mono" style={{ fontSize: 11.5 }}>v{ag.version}</div>
                        </td>
                        <td>
                          <code className="mono">{ag.credential_prefix ? `${ag.credential_prefix}...` : "—"}</code>
                        </td>
                        <td>{ag.discovered_server_count}</td>
                        <td className="muted" style={{ fontSize: 12 }}>
                          {ag.last_heartbeat_at ? new Date(ag.last_heartbeat_at).toLocaleString() : "—"}
                        </td>
                        <td className="muted" style={{ fontSize: 12 }}>
                          {new Date(ag.created_at).toLocaleDateString()}
                        </td>
                        <td>
                          {ag.status !== "revoked" && (user?.role === "admin" || user?.role === "owner") ? (
                            <button
                              type="button"
                              className="btn btn-sm btn-danger"
                              onClick={() => setRevokeTarget(ag)}
                            >
                              <ShieldOff size={13} /> Revoke
                            </button>
                          ) : (
                            <span className="muted">{ag.revoked_at ? "Revoked" : "—"}</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            <div className="mobile-only-cards">
              {agents.map((ag) => {
                const health = formatHealthIndicator(ag);
                return (
                  <div key={ag.agent_id} className="card" style={{ padding: 12 }}>
                    <div className="row" style={{ justifyContent: "space-between", marginBottom: 6 }}>
                      <strong>{ag.name}</strong>
                      <StatusBadge status={ag.status} />
                    </div>
                    <div style={{ fontSize: 12, color: health.color, marginBottom: 4 }}>{health.label}</div>
                    <div className="muted" style={{ fontSize: 12 }}>
                      {ag.platform} v{ag.version} · {ag.discovered_server_count} servers
                    </div>
                  </div>
                );
              })}
            </div>
          </>
        )}
      </div>

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        title="Revoke Agent Credential?"
        description={`Revoking '${revokeTarget?.name}' immediately invalidates its rotating credential and stops future inventory uploads.`}
        confirmLabel="Revoke Agent"
        onConfirm={() => void confirmRevoke()}
        onCancel={() => setRevokeTarget(null)}
      />
    </div>
  );
}
