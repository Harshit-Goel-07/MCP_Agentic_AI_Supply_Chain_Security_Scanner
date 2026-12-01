import { useEffect, useState } from "react";
import {
  Activity,
  Cpu,
  GitBranch,
  Plus,
  ScanSearch,
  Server,
  ShieldAlert,
  ShieldCheck,
  Wrench,
} from "lucide-react";
import { Link } from "react-router-dom";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { ApiError, apiRequest } from "../api/client";
import { SeverityBadge } from "../components/ui/Badges";
import { EmptyState, PageSkeleton } from "../components/ui/StateViews";
import { useAuth } from "../context/AuthContext";

interface AnalyticsResponse {
  kpis: {
    security_posture: number | null;
    highest_risk_score: number | null;
    registered_servers: number;
    assessed_servers: number;
    awaiting_assessment: number;
    connected_agents: number;
    disconnected_agents: number;
    discovered_tools: number;
    open_critical_findings: number;
    open_alerts: number;
    tool_changes_detected: number;
  };
  findings_over_time: Array<{
    date: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
  }>;
  posture_history?: Array<{
    date: string;
    posture: number;
    risk_score: number;
  }>;
  severity_distribution: Record<string, number>;
  server_risk_distribution: Array<{
    server_id: string;
    name: string;
    client: string;
    risk_score: number;
    assessed: boolean;
    tool_count: number;
    status: string;
  }>;
  discovery_timeline: Array<{
    date: string;
    runs: number;
    added: number;
    modified: number;
    removed: number;
  }>;
  recent_findings: Array<{
    id: string;
    scan_id: string;
    rule_id: string;
    owasp_mcp_id: string | null;
    severity: string;
    confidence: number;
    server: string | null;
    tool: string | null;
    title: string;
    created_at: string;
  }>;
  recent_activity: Array<{
    id: string;
    type: string;
    title: string;
    detail: string;
    timestamp: string;
    resource_id: string | null;
  }>;
}

const SEV_COLORS: Record<string, string> = {
  critical: "#e11d48",
  high: "#f59e0b",
  medium: "#eab308",
  low: "#38bdf8",
  info: "#64748b",
};

export function DashboardPage() {
  const { user } = useAuth();
  const [data, setData] = useState<AnalyticsResponse | null>(null);
  const [days, setDays] = useState(30);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    setLoading(true);
    (async () => {
      try {
        const res = await apiRequest<AnalyticsResponse>(`/api/v1/inventory/analytics?days=${days}`);
        if (active) setData(res);
      } catch (err) {
        if (active) setError(err instanceof ApiError ? err.detail : "Failed to load security overview.");
      } finally {
        if (active) setLoading(false);
      }
    })();
    return () => {
      active = false;
    };
  }, [user?.org_id, days]);

  if (loading) return <PageSkeleton rows={6} />;

  const kpis = data?.kpis;
  const sevData = Object.entries(data?.severity_distribution || {}).map(([name, count]) => ({
    name: name.toUpperCase(),
    key: name,
    count,
  }));

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Security Overview</h1>
          <p className="page-desc">
            Monitor the security posture of your AI agents and MCP integrations.
          </p>
        </div>
        <div className="header-actions">
          <select
            aria-label="Dashboard time range"
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
            style={{ width: 136 }}
          >
            <option value={7}>Last 7 days</option>
            <option value={14}>Last 14 days</option>
            <option value={30}>Last 30 days</option>
            <option value={90}>Last 90 days</option>
          </select>
          <Link to="/inventory/servers/new" className="btn" style={{ whiteSpace: "nowrap" }}>
            <Plus size={15} />
            Register MCP Server
          </Link>
          <Link to="/scans/new" className="btn btn-primary" style={{ whiteSpace: "nowrap" }}>
            <ScanSearch size={15} />
            Run Security Scan
          </Link>
        </div>
      </div>

      {error && (
        <div role="alert" className="alert alert-error">
          {error}
        </div>
      )}

      {/* Prominent Security Posture Visualization & Score History */}
      <div className="card posture-banner">
        <div>
          <div className="muted" style={{ fontSize: 12, textTransform: "uppercase", letterSpacing: 0.6 }}>
            Organization Security Posture
          </div>
          <div className="row" style={{ alignItems: "baseline", gap: 10, marginTop: 6 }}>
            <span style={{ fontSize: 36, fontWeight: 800, lineHeight: 1 }}>
              {kpis?.security_posture !== null && kpis?.security_posture !== undefined
                ? `${kpis.security_posture}%`
                : "—"}
            </span>
            <span className="muted" style={{ fontSize: 12.5 }}>
              {kpis?.highest_risk_score !== null && kpis?.highest_risk_score !== undefined
                ? `Peak risk ${kpis.highest_risk_score}/100`
                : "Awaiting first scan"}
            </span>
          </div>
          <div style={{ marginTop: 10, height: 8, background: "var(--surface-elevated)", borderRadius: 99, overflow: "hidden" }}>
            <div
              style={{
                width: `${kpis?.security_posture ?? 0}%`,
                height: "100%",
                background:
                  (kpis?.security_posture ?? 0) >= 75
                    ? "var(--teal)"
                    : (kpis?.security_posture ?? 0) >= 50
                      ? "var(--high)"
                      : "var(--critical)",
                transition: "width 250ms ease",
              }}
            />
          </div>
          <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>
            {kpis?.assessed_servers ?? 0} of {kpis?.registered_servers ?? 0} servers assessed ·{" "}
            {kpis?.open_critical_findings ?? 0} critical findings
          </div>
        </div>
        <div style={{ width: "100%", height: 130 }}>
          {data?.posture_history && data.posture_history.length > 0 ? (
            <ResponsiveContainer>
              <AreaChart data={data.posture_history}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                <XAxis dataKey="date" stroke="var(--muted)" fontSize={11} />
                <YAxis domain={[0, 100]} stroke="var(--muted)" fontSize={11} />
                <Tooltip
                  contentStyle={{
                    background: "var(--surface-elevated)",
                    border: "1px solid var(--border-strong)",
                    borderRadius: 8,
                  }}
                />
                <Area type="monotone" dataKey="posture" name="Posture %" stroke="#14b8a6" fill="#14b8a6" fillOpacity={0.22} />
              </AreaChart>
            </ResponsiveContainer>
          ) : (
            <div className="muted" style={{ fontSize: 12.5, paddingTop: 32, textAlign: "center" }}>
              Score history appears after completed security scans in the selected window.
            </div>
          )}
        </div>
      </div>

      {/* 6 Real DB-Backed KPI Cards */}
      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-header">
            <span>Security Posture</span>
            <ShieldCheck size={16} color="var(--teal)" />
          </div>
          <div className="kpi-num">
            {kpis?.security_posture !== null && kpis?.security_posture !== undefined
              ? `${kpis.security_posture}%`
              : "—"}
          </div>
          <div className="kpi-foot">
            {kpis?.highest_risk_score !== null && kpis?.highest_risk_score !== undefined
              ? `Peak risk: ${kpis.highest_risk_score}/100`
              : "No assessed servers yet"}
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-header">
            <span>Registered MCP Servers</span>
            <Server size={16} color="var(--accent)" />
          </div>
          <div className="kpi-num">{kpis?.registered_servers ?? 0}</div>
          <div className="kpi-foot">
            {kpis?.assessed_servers ?? 0} assessed · {kpis?.awaiting_assessment ?? 0} awaiting
          </div>
        </div>

        <div className="kpi-card">
          <div className="kpi-header">
            <span>Connected Agents</span>
            <Cpu size={16} color="var(--success)" />
          </div>
          <div className="kpi-num">{kpis?.connected_agents ?? 0}</div>
          <div className="kpi-foot">{kpis?.disconnected_agents ?? 0} disconnected</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-header">
            <span>Discovered Tools</span>
            <Wrench size={16} color="var(--low)" />
          </div>
          <div className="kpi-num">{kpis?.discovered_tools ?? 0}</div>
          <div className="kpi-foot">Active across inventory</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-header">
            <span>Critical Findings</span>
            <ShieldAlert size={16} color="var(--critical)" />
          </div>
          <div className="kpi-num" style={{ color: (kpis?.open_critical_findings ?? 0) > 0 ? "var(--critical)" : undefined }}>
            {kpis?.open_critical_findings ?? 0}
          </div>
          <div className="kpi-foot">{kpis?.open_alerts ?? 0} open security alerts</div>
        </div>

        <div className="kpi-card">
          <div className="kpi-header">
            <span>Tool Changes Detected</span>
            <GitBranch size={16} color="var(--high)" />
          </div>
          <div className="kpi-num">{kpis?.tool_changes_detected ?? 0}</div>
          <div className="kpi-foot">Modified or removed versions</div>
        </div>
      </div>

      {/* Charts Grid */}
      <div className="charts-grid">
        <div className="card">
          <h2 className="card-title">Security Findings Over Time</h2>
          <p className="muted" style={{ fontSize: 12, marginTop: 0 }}>
            Daily recorded findings by severity from persistent scan jobs
          </p>
          {data && data.findings_over_time.length > 0 ? (
            <div style={{ width: "100%", height: 220 }}>
              <ResponsiveContainer>
                <AreaChart data={data.findings_over_time}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis dataKey="date" stroke="var(--muted)" fontSize={11} />
                  <YAxis stroke="var(--muted)" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      background: "var(--surface-elevated)",
                      border: "1px solid var(--border-strong)",
                      borderRadius: 8,
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: 11 }} />
                  <Area type="monotone" dataKey="critical" name="Critical" stackId="1" stroke="#e11d48" fill="#e11d48" fillOpacity={0.35} />
                  <Area type="monotone" dataKey="high" name="High" stackId="1" stroke="#f59e0b" fill="#f59e0b" fillOpacity={0.35} />
                  <Area type="monotone" dataKey="medium" name="Medium" stackId="1" stroke="#eab308" fill="#eab308" fillOpacity={0.25} />
                  <Area type="monotone" dataKey="low" name="Low" stackId="1" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.25} />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState
              title="No findings timeline yet"
              description="Run a security scan or assess an inventory server to populate findings over time."
            />
          )}
        </div>

        <div className="card">
          <h2 className="card-title">Severity Distribution</h2>
          <p className="muted" style={{ fontSize: 12, marginTop: 0 }}>
            Breakdown of recorded findings across severity levels
          </p>
          {sevData.some((d) => d.count > 0) ? (
            <div style={{ width: "100%", height: 220 }}>
              <ResponsiveContainer>
                <BarChart data={sevData}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis dataKey="name" stroke="var(--muted)" fontSize={11} />
                  <YAxis stroke="var(--muted)" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      background: "var(--surface-elevated)",
                      border: "1px solid var(--border-strong)",
                      borderRadius: 8,
                    }}
                  />
                  <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                    {sevData.map((entry) => (
                      <Cell key={entry.key} fill={SEV_COLORS[entry.key] || "#64748b"} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState
              title="No severity data yet"
              description="Severity counts appear automatically once scans complete."
            />
          )}
        </div>

        <div className="card">
          <h2 className="card-title">Server Security Posture (Risk Score)</h2>
          <p className="muted" style={{ fontSize: 12, marginTop: 0 }}>
            Assessed risk score (0–100) across registered MCP servers
          </p>
          {data && data.server_risk_distribution.length > 0 ? (
            <div style={{ width: "100%", height: 220 }}>
              <ResponsiveContainer>
                <BarChart data={data.server_risk_distribution}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis dataKey="name" stroke="var(--muted)" fontSize={11} />
                  <YAxis stroke="var(--muted)" fontSize={11} domain={[0, 100]} />
                  <Tooltip
                    contentStyle={{
                      background: "var(--surface-elevated)",
                      border: "1px solid var(--border-strong)",
                      borderRadius: 8,
                    }}
                  />
                  <Bar dataKey="risk_score" fill="#3b82f6" radius={[6, 6, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState
              title="No servers registered"
              description="Register an MCP server or enroll a local agent to track server risk posture."
            />
          )}
        </div>

        <div className="card">
          <h2 className="card-title">Discovery Activity Timeline</h2>
          <p className="muted" style={{ fontSize: 12, marginTop: 0 }}>
            Tool additions, modifications, and removals over discovery runs
          </p>
          {data && data.discovery_timeline.length > 0 ? (
            <div style={{ width: "100%", height: 220 }}>
              <ResponsiveContainer>
                <BarChart data={data.discovery_timeline}>
                  <CartesianGrid strokeDasharray="3 3" stroke="var(--border)" />
                  <XAxis dataKey="date" stroke="var(--muted)" fontSize={11} />
                  <YAxis stroke="var(--muted)" fontSize={11} allowDecimals={false} />
                  <Tooltip
                    contentStyle={{
                      background: "var(--surface-elevated)",
                      border: "1px solid var(--border-strong)",
                      borderRadius: 8,
                    }}
                  />
                  <Bar dataKey="added" fill="#14b8a6" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="modified" fill="#f59e0b" radius={[4, 4, 0, 0]} />
                  <Bar dataKey="removed" fill="#e11d48" radius={[4, 4, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <EmptyState
              title="No discovery runs yet"
              description="Discovery events are recorded when servers or agents submit tool inventories."
            />
          )}
        </div>
      </div>

      {/* Bottom Split: Recent Findings Table + Real Activity Timeline */}
      <div className="split-grid">
        <div className="card">
          <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
            <h2 className="card-title" style={{ margin: 0 }}>
              Recent Findings
            </h2>
            <Link to="/history" style={{ fontSize: 12.5 }}>
              View all reports
            </Link>
          </div>
          {!data || data.recent_findings.length === 0 ? (
            <EmptyState
              title="No findings recorded"
              description="Submit an MCP manifest or assess a discovered server to inspect security findings."
            />
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Finding</th>
                    <th>Server / Tool</th>
                    <th>Confidence</th>
                    <th>Detected</th>
                    <th>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {data.recent_findings.map((f) => (
                    <tr key={f.id}>
                      <td>
                        <SeverityBadge severity={f.severity} />
                      </td>
                      <td>
                        <div style={{ fontWeight: 600 }}>{f.title}</div>
                        <div className="muted mono" style={{ fontSize: 11.5 }}>
                          {f.rule_id}
                        </div>
                      </td>
                      <td>{f.tool || f.server || "—"}</td>
                      <td>{Math.round(f.confidence * 100)}%</td>
                      <td className="muted" style={{ fontSize: 12 }}>
                        {new Date(f.created_at).toLocaleString()}
                      </td>
                      <td>
                        <Link to={`/scans/${f.scan_id}`} className="btn btn-sm">
                          Investigate
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="card">
          <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
            <h2 className="card-title" style={{ margin: 0 }}>
              Recent Activity
            </h2>
            <Link to="/inventory/discovery" style={{ fontSize: 12.5 }}>
              Discovery log
            </Link>
          </div>
          {!data || data.recent_activity.length === 0 ? (
            <EmptyState
              title="No activity yet"
              description="Agent enrollments, server discoveries, tool changes, and scans appear here."
              icon={<Activity size={24} />}
            />
          ) : (
            <div style={{ display: "flex", flexDirection: "column", gap: 10 }}>
              {data.recent_activity.slice(0, 10).map((ev) => (
                <div
                  key={ev.id}
                  style={{
                    padding: "10px 12px",
                    borderRadius: 8,
                    background: "var(--surface-elevated)",
                    border: "1px solid var(--border)",
                  }}
                >
                  <div style={{ fontWeight: 600, fontSize: 13 }}>{ev.title}</div>
                  <div className="muted" style={{ fontSize: 12 }}>
                    {ev.detail} &middot; {new Date(ev.timestamp).toLocaleString()}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
