import { useEffect, useState } from "react";
import { Ban, CheckCircle2, Plus, Shield, ShieldCheck, Trash2 } from "lucide-react";
import { ApiError, apiRequest } from "../api/client";
import { StatusBadge } from "../components/ui/Badges";
import { EmptyState, PageSkeleton } from "../components/ui/StateViews";
import { useToast } from "../components/ui/ToastContext";

interface GatewayItem {
  gateway_id: string;
  name: string;
  environment: string;
  version: string;
  status: string;
  failure_mode: string;
  upstream_count: number;
  last_heartbeat_at: string | null;
  created_at: string;
}

interface GatewayPolicyItem {
  policy_id: string;
  name: string;
  enabled: boolean;
  priority: number;
  action: "ALLOW" | "WARN" | "BLOCK";
  server_name: string | null;
  tool_name: string | null;
  min_risk_level: string | null;
  capability: string | null;
  is_exception: boolean;
  reason: string;
}

interface GatewayAuditItem {
  event_id: string;
  gateway_id: string;
  request_id: string;
  server_name: string;
  tool_name: string | null;
  method: string;
  decision: "ALLOW" | "WARN" | "BLOCK";
  reason: string;
  capability_summary: string;
  redacted_args_summary: Record<string, string>;
  latency_ms: number | null;
  event_timestamp: string;
}

export function GatewayPage() {
  const { pushToast } = useToast();
  const [gateways, setGateways] = useState<GatewayItem[]>([]);
  const [policies, setPolicies] = useState<GatewayPolicyItem[]>([]);
  const [audit, setAudit] = useState<GatewayAuditItem[]>([]);
  const [summary, setSummary] = useState({ ALLOW: 0, WARN: 0, BLOCK: 0 });
  const [decisionFilter, setDecisionFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [gwName, setGwName] = useState("prod-gateway-1");
  const [enrollToken, setEnrollToken] = useState<string | null>(null);

  const [polName, setPolName] = useState("");
  const [polAction, setPolAction] = useState<"BLOCK" | "WARN" | "ALLOW">("BLOCK");
  const [polServer, setPolServer] = useState("");
  const [polTool, setPolTool] = useState("");
  const [polCap, setPolCap] = useState("");
  const [polReason, setPolReason] = useState("");

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const q = decisionFilter ? `?decision=${encodeURIComponent(decisionFilter)}` : "";
      const [gwRes, polRes, audRes] = await Promise.all([
        apiRequest<{ items: GatewayItem[] }>("/api/v1/gateways"),
        apiRequest<{ items: GatewayPolicyItem[] }>("/api/v1/gateways/policies"),
        apiRequest<{ items: GatewayAuditItem[]; summary: { ALLOW: number; WARN: number; BLOCK: number } }>(
          `/api/v1/gateways/audit${q}`
        ),
      ]);
      setGateways(gwRes.items);
      setPolicies(polRes.items);
      setAudit(audRes.items);
      setSummary(audRes.summary);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load gateway data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [decisionFilter]);

  const createEnrollToken = async () => {
    try {
      const res = await apiRequest<{ enrollment_token: string }>("/api/v1/gateways/enrollment-tokens", {
        method: "POST",
        body: JSON.stringify({ name: gwName, environment: "production", failure_mode: "fail_closed" }),
      });
      setEnrollToken(res.enrollment_token);
      pushToast("Gateway enrollment token generated.", "success");
      await load();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to create gateway token.", "error");
    }
  };

  const revokeGateway = async (id: string) => {
    try {
      await apiRequest(`/api/v1/gateways/${id}/revoke`, { method: "POST" });
      pushToast("Gateway revoked.", "success");
      await load();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to revoke gateway.", "error");
    }
  };

  const createPolicy = async () => {
    try {
      await apiRequest("/api/v1/gateways/policies", {
        method: "POST",
        body: JSON.stringify({
          name: polName || `${polAction} ${polTool || polCap || "policy"}`,
          action: polAction,
          server_name: polServer.trim() || null,
          tool_name: polTool.trim() || null,
          capability: polCap || null,
          reason: polReason.trim(),
        }),
      });
      setPolName("");
      setPolServer("");
      setPolTool("");
      setPolCap("");
      setPolReason("");
      pushToast("Gateway policy created.", "success");
      await load();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to create policy.", "error");
    }
  };

  const deletePolicy = async (id: string) => {
    try {
      await apiRequest(`/api/v1/gateways/policies/${id}`, { method: "DELETE" });
      pushToast("Policy deleted.", "success");
      await load();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to delete policy.", "error");
    }
  };

  if (loading) return <PageSkeleton rows={5} />;

  const activeCount = gateways.filter((g) => g.status === "connected").length;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Security Gateway</h1>
          <p className="page-desc">
            Optional customer-operated MCP proxy deployments, ALLOW/WARN/BLOCK policies, and redacted invocation audit logs.
          </p>
        </div>
      </div>

      {error && <div role="alert" className="alert alert-error">{error}</div>}

      <div className="kpi-grid" style={{ marginBottom: 16 }}>
        <div className="kpi-card">
          <div className="kpi-label">Gateways Connected</div>
          <div className="kpi-value">{activeCount} / {gateways.length}</div>
          <div className="kpi-sub">Authenticated heartbeat telemetry</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Blocked Invocations</div>
          <div className="kpi-value" style={{ color: "var(--sev-critical)" }}>{summary.BLOCK}</div>
          <div className="kpi-sub">Stopped before upstream</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Warning Events</div>
          <div className="kpi-value" style={{ color: "var(--sev-high)" }}>{summary.WARN}</div>
          <div className="kpi-sub">Audited policy warnings</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-label">Allowed Invocations</div>
          <div className="kpi-value" style={{ color: "var(--accent-2)" }}>{summary.ALLOW}</div>
          <div className="kpi-sub">Permitted MCP calls</div>
        </div>
      </div>

      <div className="grid-2" style={{ gap: 16, marginBottom: 16 }}>
        <div className="card">
          <h2 style={{ fontSize: 16, marginBottom: 8 }}>Gateway Deployments</h2>
          <div className="row" style={{ gap: 8, marginBottom: 12 }}>
            <input value={gwName} onChange={(e) => setGwName(e.target.value)} placeholder="Gateway name" />
            <button type="button" className="btn btn-primary btn-sm" onClick={() => void createEnrollToken()}>
              <Plus size={14} /> Enroll Gateway
            </button>
          </div>
          {enrollToken && (
            <div className="alert" style={{ marginBottom: 12 }}>
              <div style={{ fontWeight: 600, fontSize: 12 }}>One-time gateway enrollment token:</div>
              <code className="mono" style={{ fontSize: 12, wordBreak: "break-all" }}>{enrollToken}</code>
            </div>
          )}
          {gateways.length === 0 ? (
            <EmptyState
              title="No security gateways deployed"
              description="Deploy mcpscan-gateway in your own VPC or workstation to mediate MCP traffic."
              icon={<Shield size={26} />}
            />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Gateway</th>
                    <th>Status</th>
                    <th>Mode</th>
                    <th>Upstreams</th>
                    <th>Last Heartbeat</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {gateways.map((g) => (
                    <tr key={g.gateway_id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{g.name}</div>
                        <div className="muted mono" style={{ fontSize: 11 }}>{g.environment} • v{g.version}</div>
                      </td>
                      <td><StatusBadge status={g.status} /></td>
                      <td className="mono" style={{ fontSize: 12 }}>{g.failure_mode}</td>
                      <td className="mono">{g.upstream_count}</td>
                      <td className="muted" style={{ fontSize: 12 }}>
                        {g.last_heartbeat_at ? new Date(g.last_heartbeat_at).toLocaleString() : "Never"}
                      </td>
                      <td>
                        {g.status !== "revoked" && (
                          <button type="button" className="btn btn-sm" onClick={() => void revokeGateway(g.gateway_id)}>
                            <Ban size={12} /> Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <h2 style={{ fontSize: 16, marginBottom: 8 }}>Policy Configuration ({policies.length})</h2>
          <div style={{ display: "grid", gap: 8, marginBottom: 12 }}>
            <div className="row" style={{ gap: 8 }}>
              <input placeholder="Policy name" value={polName} onChange={(e) => setPolName(e.target.value)} />
              <select value={polAction} onChange={(e) => setPolAction(e.target.value as "BLOCK" | "WARN" | "ALLOW")} style={{ maxWidth: 120 }}>
                <option value="BLOCK">BLOCK</option>
                <option value="WARN">WARN</option>
                <option value="ALLOW">ALLOW</option>
              </select>
            </div>
            <div className="row" style={{ gap: 8 }}>
              <input placeholder="Server name (optional)" value={polServer} onChange={(e) => setPolServer(e.target.value)} />
              <input placeholder="Tool name (optional)" value={polTool} onChange={(e) => setPolTool(e.target.value)} />
              <select value={polCap} onChange={(e) => setPolCap(e.target.value)} style={{ maxWidth: 160 }}>
                <option value="">Any capability</option>
                <option value="EXECUTE">EXECUTE</option>
                <option value="EGRESS">EGRESS</option>
                <option value="READ_SENSITIVE">READ_SENSITIVE</option>
                <option value="WRITE_STATE">WRITE_STATE</option>
              </select>
            </div>
            <div className="row" style={{ gap: 8 }}>
              <input placeholder="Reason / justification" value={polReason} onChange={(e) => setPolReason(e.target.value)} />
              <button type="button" className="btn btn-primary btn-sm" onClick={() => void createPolicy()}>
                Add Policy
              </button>
            </div>
          </div>

          {policies.length === 0 ? (
            <p className="muted" style={{ fontSize: 13 }}>No custom gateway policies configured yet.</p>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Policy</th>
                    <th>Action</th>
                    <th>Target</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {policies.map((p) => (
                    <tr key={p.policy_id}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{p.name}</div>
                        <div className="muted" style={{ fontSize: 12 }}>{p.reason || "-"}</div>
                      </td>
                      <td><StatusBadge status={p.action.toLowerCase()} /></td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {[p.server_name || "*", p.tool_name || "*", p.capability || ""].filter(Boolean).join(" :: ")}
                      </td>
                      <td>
                        <button type="button" className="btn btn-sm" onClick={() => void deletePolicy(p.policy_id)}>
                          <Trash2 size={12} />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <div className="card">
        <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
          <h2 style={{ fontSize: 16 }}>Gateway Audit History ({audit.length})</h2>
          <select value={decisionFilter} onChange={(e) => setDecisionFilter(e.target.value)} style={{ maxWidth: 160 }}>
            <option value="">All decisions</option>
            <option value="BLOCK">BLOCK</option>
            <option value="WARN">WARN</option>
            <option value="ALLOW">ALLOW</option>
          </select>
        </div>
        {audit.length === 0 ? (
          <EmptyState
            title="No gateway audit events yet"
            description="Mediated MCP tool discoveries and tool calls appear here with sensitive arguments redacted."
            icon={<ShieldCheck size={26} />}
          />
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Decision</th>
                  <th>Server :: Tool</th>
                  <th>Reason</th>
                  <th>Redacted Args</th>
                  <th>Timestamp</th>
                </tr>
              </thead>
              <tbody>
                {audit.map((ev) => (
                  <tr key={ev.event_id}>
                    <td>
                      <span className="row" style={{ gap: 4 }}>
                        {ev.decision === "ALLOW" && <CheckCircle2 size={13} color="var(--accent-2)" />}
                        <StatusBadge status={ev.decision.toLowerCase()} />
                      </span>
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {ev.server_name}::{ev.tool_name || ev.method}
                    </td>
                    <td style={{ fontSize: 12 }}>{ev.reason}</td>
                    <td className="mono muted" style={{ fontSize: 11 }}>
                      {Object.keys(ev.redacted_args_summary).join(", ") || "-"}
                    </td>
                    <td className="muted" style={{ fontSize: 12 }}>{new Date(ev.event_timestamp).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
