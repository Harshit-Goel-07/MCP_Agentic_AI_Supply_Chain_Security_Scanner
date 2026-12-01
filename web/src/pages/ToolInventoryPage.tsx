import { useEffect, useState } from "react";
import { History, Search, Wrench, X } from "lucide-react";
import { Link, useSearchParams } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { StatusBadge } from "../components/ui/Badges";
import { EmptyState, PageSkeleton } from "../components/ui/StateViews";
import { useAuth } from "../context/AuthContext";

interface ToolItem {
  tool_id: string;
  server_id: string;
  server_name: string | null;
  name: string;
  description: string;
  current_version: number;
  current_fingerprint: string;
  status: string;
  capabilities: string[];
  first_seen_at: string;
  last_seen_at: string;
}

export function ToolInventoryPage() {
  const { user } = useAuth();
  const [searchParams] = useSearchParams();
  const [items, setItems] = useState<ToolItem[]>([]);
  const [total, setTotal] = useState(0);
  const [query, setQuery] = useState(() => searchParams.get("q") || "");
  const [statusFilter, setStatusFilter] = useState("");
  const [selectedTool, setSelectedTool] = useState<ToolItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async (overrideQuery?: string) => {
    setLoading(true);
    setError(null);
    try {
      const qVal = overrideQuery !== undefined ? overrideQuery : query;
      const params = new URLSearchParams({ limit: "30", offset: "0" });
      if (qVal.trim()) params.set("q", qVal.trim());
      if (statusFilter) params.set("status", statusFilter);
      const res = await apiRequest<{ items: ToolItem[]; total: number }>(
        `/api/v1/inventory/tools?${params.toString()}`
      );
      setItems(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load tool inventory.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const urlQ = searchParams.get("q") || "";
    setQuery(urlQ);
    void load(urlQ);
  }, [user?.org_id, statusFilter, searchParams]);

  if (loading && items.length === 0) return <PageSkeleton rows={5} />;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Tool Inventory ({total})</h1>
          <p className="page-desc">
            Inspect discovered MCP tool definitions, inferred capabilities, and canonical v2 fingerprints.
          </p>
        </div>
      </div>

      {error && <div role="alert" className="alert alert-error">{error}</div>}

      <div className="card" style={{ marginBottom: 16 }}>
        <div className="row">
          <div style={{ position: "relative", flex: 1, minWidth: 220, maxWidth: 320 }}>
            <Search size={14} className="global-search-icon" style={{ top: 12 }} />
            <input
              type="text"
              placeholder="Filter by tool name..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              style={{ paddingLeft: 32 }}
            />
          </div>
          <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} style={{ maxWidth: 180 }}>
            <option value="">All statuses</option>
            <option value="active">Active</option>
            <option value="removed">Removed</option>
          </select>
          <button type="button" className="btn" onClick={() => void load()}>
            Search
          </button>
        </div>
      </div>

      <div className="card">
        {items.length === 0 ? (
          <EmptyState
            title="No tools discovered yet"
            description="Register a server or sync an agent to populate your organization's MCP tool inventory."
            icon={<Wrench size={28} />}
          />
        ) : (
          <>
            <div className="table-wrap desktop-only-table">
              <table>
                <thead>
                  <tr>
                    <th>Tool</th>
                    <th>Server</th>
                    <th>Capabilities</th>
                    <th>Version</th>
                    <th>Fingerprint</th>
                    <th>First / Last Seen</th>
                    <th>Status</th>
                    <th>History</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((t) => (
                    <tr
                      key={t.tool_id}
                      className="table-row-interactive"
                      onClick={() => setSelectedTool(t)}
                    >
                      <td>
                        <div style={{ fontWeight: 600 }}>{t.name}</div>
                        <div className="muted" style={{ fontSize: 12, maxWidth: 280 }}>
                          {t.description ? t.description.slice(0, 90) : "—"}
                        </div>
                      </td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <Link to={`/inventory/servers/${t.server_id}`}>
                          {t.server_name || t.server_id.slice(0, 8)}
                        </Link>
                      </td>
                      <td>
                        {t.capabilities.length ? (
                          <div className="row" style={{ gap: 4 }}>
                            {t.capabilities.map((c) => (
                              <span key={c} className="badge badge-teal">{c}</span>
                            ))}
                          </div>
                        ) : (
                          <span className="muted">Pending scan</span>
                        )}
                      </td>
                      <td>v{t.current_version}</td>
                      <td><code className="mono">{t.current_fingerprint.slice(0, 12)}</code></td>
                      <td className="muted" style={{ fontSize: 11.5 }}>
                        <div>{new Date(t.first_seen_at).toLocaleDateString()}</div>
                        <div>{new Date(t.last_seen_at).toLocaleString()}</div>
                      </td>
                      <td><StatusBadge status={t.status} /></td>
                      <td onClick={(e) => e.stopPropagation()}>
                        <Link to={`/inventory/tools/${t.tool_id}/versions`} className="btn btn-sm">
                          <History size={13} /> Versions
                        </Link>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <div className="mobile-only-cards">
              {items.map((t) => (
                <div key={t.tool_id} className="card" style={{ padding: 12 }} onClick={() => setSelectedTool(t)}>
                  <div className="row" style={{ justifyContent: "space-between", marginBottom: 4 }}>
                    <strong>{t.name}</strong>
                    <StatusBadge status={t.status} />
                  </div>
                  <div className="muted" style={{ fontSize: 12, marginBottom: 6 }}>
                    {t.server_name || t.server_id.slice(0, 8)} · v{t.current_version}
                  </div>
                  <Link to={`/inventory/tools/${t.tool_id}/versions`} className="btn btn-sm" onClick={(e) => e.stopPropagation()}>
                    <History size={13} /> Versions
                  </Link>
                </div>
              ))}
            </div>
          </>
        )}
      </div>

      {selectedTool && (
        <div
          role="dialog"
          aria-label="Tool detail panel"
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.55)",
            display: "flex",
            justifyContent: "flex-end",
            zIndex: 60,
          }}
          onClick={() => setSelectedTool(null)}
        >
          <div
            className="card"
            style={{ width: "min(480px, 95vw)", height: "100%", overflowY: "auto", borderRadius: 0, padding: 20 }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
              <StatusBadge status={selectedTool.status} />
              <button type="button" className="btn btn-sm" onClick={() => setSelectedTool(null)} aria-label="Close panel">
                <X size={15} />
              </button>
            </div>
            <h2 style={{ fontSize: 18, marginBottom: 4 }}>{selectedTool.name}</h2>
            <p className="muted" style={{ fontSize: 13, marginBottom: 12 }}>
              Server: {selectedTool.server_name || selectedTool.server_id} · Version v{selectedTool.current_version}
            </p>
            <p style={{ fontSize: 13, marginBottom: 12 }}>{selectedTool.description || "No description provided."}</p>
            <div style={{ marginBottom: 12 }}>
              <div className="muted" style={{ fontSize: 12, marginBottom: 4 }}>Canonical v2 Fingerprint</div>
              <code className="mono" style={{ fontSize: 11.5, wordBreak: "break-all" }}>{selectedTool.current_fingerprint}</code>
            </div>
            <div className="row" style={{ gap: 6, marginBottom: 16 }}>
              {selectedTool.capabilities.map((c) => (
                <span key={c} className="badge badge-teal">{c}</span>
              ))}
            </div>
            <div className="row" style={{ gap: 8 }}>
              <Link to={`/inventory/tools/${selectedTool.tool_id}/versions`} className="btn btn-primary btn-sm">
                <History size={13} /> View Version History
              </Link>
              <Link to={`/inventory/servers/${selectedTool.server_id}`} className="btn btn-sm">
                View Server
              </Link>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
