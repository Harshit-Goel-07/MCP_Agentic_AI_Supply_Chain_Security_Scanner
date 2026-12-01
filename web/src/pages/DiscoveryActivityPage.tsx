import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";

interface DiscoveryRunItem {
  id: string;
  server_id: string | null;
  server_name: string | null;
  source: string;
  status: string;
  protocol_version: string | null;
  tools_discovered: number;
  tools_added: number;
  tools_modified: number;
  tools_removed: number;
  errors: string[];
  started_at: string;
}

export function DiscoveryActivityPage() {
  const { user } = useAuth();
  const [runs, setRuns] = useState<DiscoveryRunItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    (async () => {
      try {
        const res = await apiRequest<{ items: DiscoveryRunItem[] }>("/api/v1/inventory/discovery-runs?limit=30");
        setRuns(res.items);
      } catch (err) {
        setError(err instanceof ApiError ? err.detail : "Failed to load discovery activity.");
      } finally {
        setLoading(false);
      }
    })();
  }, [user?.org_id]);

  return (
    <div>
      <h1>Discovery Activity</h1>
      {error && <div role="alert" className="alert alert-error">{error}</div>}
      <div className="card">
        {loading ? (
          <p className="muted">Loading discovery runs...</p>
        ) : runs.length === 0 ? (
          <p className="muted">No discovery runs recorded yet.</p>
        ) : (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Server</th>
                  <th>Source</th>
                  <th>Status</th>
                  <th>Protocol</th>
                  <th>Discovered</th>
                  <th>Added / Mod / Rem</th>
                </tr>
              </thead>
              <tbody>
                {runs.map((r) => (
                  <tr key={r.id}>
                    <td>{new Date(r.started_at).toLocaleString()}</td>
                    <td>
                      {r.server_id ? (
                        <Link to={`/inventory/servers/${r.server_id}`}>{r.server_name || r.server_id.slice(0, 8)}</Link>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td>{r.source}</td>
                    <td>{r.status}</td>
                    <td>{r.protocol_version || "—"}</td>
                    <td>{r.tools_discovered}</td>
                    <td>+{r.tools_added} / ~{r.tools_modified} / -{r.tools_removed}</td>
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
