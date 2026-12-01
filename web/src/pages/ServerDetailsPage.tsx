import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";

interface ServerDetailsPayload {
  server: {
    server_id: string;
    name: string;
    client: string;
    transport: string;
    endpoint_url: string | null;
    protocol_version: string | null;
    status: string;
    tool_count: number;
    risk_score: number | null;
    last_scan_id: string | null;
    last_discovery_at: string | null;
  };
  tools: Array<{
    tool_id: string;
    name: string;
    current_version: number;
    current_fingerprint: string;
    description: string;
    capabilities: string[];
    status: string;
  }>;
  snapshots: Array<{
    id: string;
    snapshot_hash: string;
    tool_count: number;
    added_count: number;
    modified_count: number;
    removed_count: number;
    created_at: string;
  }>;
}

export function ServerDetailsPage() {
  const { serverId } = useParams<{ serverId: string }>();
  const navigate = useNavigate();
  const [data, setData] = useState<ServerDetailsPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    if (!serverId) return;
    setLoading(true);
    try {
      const res = await apiRequest<ServerDetailsPayload>(`/api/v1/inventory/servers/${serverId}`);
      setData(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load server details.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    void load();
  }, [serverId]);

  const handleScan = async () => {
    if (!serverId) return;
    setScanning(true);
    setError(null);
    try {
      const res = await apiRequest<{ job_id?: string; scan_id: string; status?: string }>(
        `/api/v1/inventory/servers/${serverId}/scan`,
        { method: "POST" }
      );
      if (res.status === "queued" && res.job_id) {
        navigate(`/jobs/${res.job_id}`);
      } else {
        navigate(`/scans/${res.scan_id}`);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to run security assessment.");
      setScanning(false);
    }
  };

  if (loading) return <p className="muted">Loading server details...</p>;
  if (!data) return <div role="alert" className="alert alert-error">{error || "Server not found."}</div>;

  const { server, tools, snapshots } = data;

  return (
    <div>
      <div className="row" style={{ justifyContent: "space-between", marginBottom: 16 }}>
        <div>
          <h1 style={{ margin: 0 }}>{server.name}</h1>
          <div className="muted">
            Client: {server.client} &middot; Transport: <code>{server.transport}</code> &middot; Status: {server.status}
          </div>
        </div>
        <div className="row">
          {server.last_scan_id && (
            <Link to={`/scans/${server.last_scan_id}`} className="btn">
              View Latest Report
            </Link>
          )}
          <button type="button" className="btn btn-primary" disabled={scanning || tools.length === 0} onClick={() => void handleScan()}>
            {scanning ? "Assessing..." : "Run Security Assessment"}
          </button>
        </div>
      </div>

      {error && <div role="alert" className="alert alert-error">{error}</div>}

      <div className="grid-cards">
        <div className="card">
          <div className="muted">Risk Score</div>
          <div className="kpi-num">{server.risk_score !== null ? `${server.risk_score}/100` : "Awaiting"}</div>
        </div>
        <div className="card">
          <div className="muted">Discovered Tools</div>
          <div className="kpi-num">{server.tool_count}</div>
        </div>
        <div className="card">
          <div className="muted">Protocol Version</div>
          <div className="kpi-num" style={{ fontSize: "1.1rem" }}>{server.protocol_version || "—"}</div>
        </div>
      </div>

      <div className="card" style={{ marginBottom: 16 }}>
        <h2>Tools ({tools.length})</h2>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Version</th>
                <th>Status</th>
                <th>Capabilities</th>
                <th>Fingerprint</th>
                <th>History</th>
              </tr>
            </thead>
            <tbody>
              {tools.map((t) => (
                <tr key={t.tool_id}>
                  <td><strong>{t.name}</strong></td>
                  <td>v{t.current_version}</td>
                  <td>{t.status}</td>
                  <td>{t.capabilities.length ? t.capabilities.join(", ") : "—"}</td>
                  <td><code>{t.current_fingerprint.slice(0, 12)}</code></td>
                  <td><Link to={`/inventory/tools/${t.tool_id}/versions`}>Versions</Link></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="card">
        <h2>Recent Inventory Snapshots</h2>
        {snapshots.length === 0 ? (
          <p className="muted">No snapshots recorded.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Tools</th>
                  <th>Added</th>
                  <th>Modified</th>
                  <th>Removed</th>
                  <th>Snapshot Hash</th>
                </tr>
              </thead>
              <tbody>
                {snapshots.map((sn) => (
                  <tr key={sn.id}>
                    <td>{new Date(sn.created_at).toLocaleString()}</td>
                    <td>{sn.tool_count}</td>
                    <td>+{sn.added_count}</td>
                    <td>~{sn.modified_count}</td>
                    <td>-{sn.removed_count}</td>
                    <td><code>{sn.snapshot_hash.slice(0, 12)}</code></td>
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
