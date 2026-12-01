import { useEffect, useState } from "react";
import { Cpu, Plus, RefreshCw, Search, Server } from "lucide-react";
import { Link } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { StatusBadge } from "../components/ui/Badges";
import { EmptyState, PageSkeleton } from "../components/ui/StateViews";
import { useAuth } from "../context/AuthContext";

interface ServerItem {
  server_id: string;
  agent_id: string | null;
  logical_group: string;
  name: string;
  client: string;
  transport: string;
  protocol_version: string | null;
  status: string;
  tool_count: number;
  risk_score: number | null;
  last_scan_id: string | null;
  last_discovery_at: string | null;
}

export function MCPServerInventoryPage() {
  const { user } = useAuth();
  const [items, setItems] = useState<ServerItem[]>([]);
  const [total, setTotal] = useState(0);
  const [connectedAgents, setConnectedAgents] = useState(0);
  const [query, setQuery] = useState("");
  const [statusFilter, setStatusFilter] = useState("");
  const [sortBy, setSortBy] = useState<"updated" | "risk" | "tools">("updated");
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const limit = 20;

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const params = new URLSearchParams({ limit: String(limit), offset: String(offset) });
      if (query.trim()) params.set("q", query.trim());
      if (statusFilter) params.set("status", statusFilter);
      const [srvRes, sumRes] = await Promise.all([
        apiRequest<{ items: ServerItem[]; total: number }>(`/api/v1/inventory/servers?${params.toString()}`),
        apiRequest<{ connected_agents: number }>("/api/v1/inventory/summary"),
      ]);
      setItems(srvRes.items);
      setTotal(srvRes.total);
      setConnectedAgents(sumRes.connected_agents);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load MCP server inventory.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [user?.org_id, statusFilter, offset]);

  const sorted = [...items].sort((a, b) => {
    if (sortBy === "risk") return (b.risk_score ?? -1) - (a.risk_score ?? -1);
    if (sortBy === "tools") return b.tool_count - a.tool_count;
    return 0;
  });

  const assessedCount = items.filter((s) => s.status === "assessed").length;
  const unassessedCount = items.filter((s) => s.status !== "assessed").length;

  if (loading && items.length === 0) return <PageSkeleton rows={5} />;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">MCP Server Inventory</h1>
          <p className="page-desc">
            Track registered and agent-discovered MCP server instances across your organization.
          </p>
        </div>
        <div className="row">
          <button type="button" className="btn" onClick={() => void load()}>
            <RefreshCw size={14} /> Refresh
          </button>
          <Link to="/inventory/agents/enroll" className="btn">
            <Cpu size={14} /> Enroll Agent
          </Link>
          <Link to="/inventory/servers/new" className="btn btn-primary">
            <Plus size={14} /> Register Server
          </Link>
        </div>
      </div>

      {error && <div role="alert" className="alert alert-error">{error}</div>}

      <div className="kpi-grid">
        <div className="kpi-card">
          <div className="kpi-header"><span>Total Servers</span><Server size={15} color="var(--accent)" /></div>
          <div className="kpi-num">{total}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-header"><span>Assessed vs Unassessed</span></div>
          <div className="kpi-num">{assessedCount} / {unassessedCount}</div>
        </div>
        <div className="kpi-card">
          <div className="kpi-header"><span>Connected Agents</span><Cpu size={15} color="var(--success)" /></div>
          <div className="kpi-num">{connectedAgents}</div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row">
          <div style={{ position: "relative", flex: 1, minWidth: 220, maxWidth: 320 }}>
            <Search size={14} className="global-search-icon" style={{ top: 12 }} />
            <input
              type="text"
              placeholder="Search server name..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              style={{ paddingLeft: 32 }}
            />
          </div>
          <select value={statusFilter} onChange={(e) => { setOffset(0); setStatusFilter(e.target.value); }} style={{ maxWidth: 210 }}>
            <option value="">All statuses</option>
            <option value="awaiting_assessment">Awaiting Assessment</option>
            <option value="queued">Queued</option>
            <option value="assessed">Assessed</option>
          </select>
          <select value={sortBy} onChange={(e) => setSortBy(e.target.value as "updated" | "risk" | "tools")} style={{ maxWidth: 180 }}>
            <option value="updated">Sort: Recent</option>
            <option value="risk">Sort: Risk Score</option>
            <option value="tools">Sort: Tool Count</option>
          </select>
          <button type="button" className="btn" onClick={() => { setOffset(0); void load(); }}>
            Apply
          </button>
        </div>
      </div>

      <div className="card">
        {sorted.length === 0 ? (
          <EmptyState
            title="No MCP servers found"
            description="Register an MCP server manually or enroll a local MCPScan Agent to begin discovery."
            action={
              <Link to="/inventory/servers/new" className="btn btn-primary">
                Register MCP Server
              </Link>
            }
          />
        ) : (
          <>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Server Identity</th>
                    <th>Client</th>
                    <th>Transport</th>
                    <th>Protocol</th>
                    <th>Tools</th>
                    <th>Risk Posture</th>
                    <th>Agent</th>
                    <th>Last Discovery</th>
                    <th>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {sorted.map((srv) => (
                    <tr key={srv.server_id}>
                      <td>
                        <Link to={`/inventory/servers/${srv.server_id}`} style={{ fontWeight: 600 }}>
                          {srv.name}
                        </Link>
                        <div><StatusBadge status={srv.status} /></div>
                      </td>
                      <td>{srv.client}</td>
                      <td><code className="mono">{srv.transport}</code></td>
                      <td>{srv.protocol_version || "—"}</td>
                      <td>{srv.tool_count}</td>
                      <td>
                        {srv.risk_score !== null ? (
                          <strong>{srv.risk_score}/100</strong>
                        ) : (
                          <span className="muted">Unassessed</span>
                        )}
                      </td>
                      <td>{srv.agent_id ? <code className="mono">{srv.agent_id.slice(0, 8)}</code> : "Manual"}</td>
                      <td className="muted" style={{ fontSize: 12 }}>
                        {srv.last_discovery_at ? new Date(srv.last_discovery_at).toLocaleString() : "—"}
                      </td>
                      <td>
                        <div className="row">
                          <Link to={`/inventory/servers/${srv.server_id}`} className="btn btn-sm">
                            Details
                          </Link>
                          {srv.last_scan_id && (
                            <Link to={`/scans/${srv.last_scan_id}`} className="btn btn-sm">
                              Scan
                            </Link>
                          )}
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            {total > limit && (
              <div className="row" style={{ justifyContent: "space-between", marginTop: 14 }}>
                <span className="muted" style={{ fontSize: 12 }}>
                  Showing {offset + 1}–{Math.min(offset + limit, total)} of {total}
                </span>
                <div className="row">
                  <button type="button" className="btn btn-sm" disabled={offset === 0} onClick={() => setOffset(Math.max(0, offset - limit))}>
                    Previous
                  </button>
                  <button type="button" className="btn btn-sm" disabled={offset + limit >= total} onClick={() => setOffset(offset + limit)}>
                    Next
                  </button>
                </div>
              </div>
            )}
          </>
        )}
      </div>
    </div>
  );
}
