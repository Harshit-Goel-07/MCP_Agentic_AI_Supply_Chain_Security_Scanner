import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";

interface ScanRow {
  scan_id: string;
  status: string;
  completeness: string;
  risk_score: number;
  findings_hash: string;
  started_at: string;
}

export function HistoryPage() {
  const [items, setItems] = useState<ScanRow[]>([]);
  const [total, setTotal] = useState(0);
  const [offset, setOffset] = useState(0);
  const [error, setError] = useState<string | null>(null);
  const limit = 10;

  useEffect(() => {
    let active = true;
    (async () => {
      try {
        const res = await apiRequest<{ items: ScanRow[]; total: number }>(
          `/api/v1/scans?limit=${limit}&offset=${offset}`
        );
        if (active) {
          setItems(res.items);
          setTotal(res.total);
        }
      } catch (err) {
        if (active) setError(err instanceof ApiError ? err.detail : "Failed to load history.");
      }
    })();
    return () => {
      active = false;
    };
  }, [offset]);

  return (
    <div className="card">
      <h1>Scan History ({total})</h1>
      {error && (
        <div role="alert" className="alert alert-error">
          {error}
        </div>
      )}
      {items.length === 0 ? (
        <p className="muted">No scans recorded yet.</p>
      ) : (
        <>
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Scan ID</th>
                  <th>Status</th>
                  <th>Risk</th>
                  <th>Completeness</th>
                  <th>Findings Hash</th>
                  <th>Started</th>
                  <th>Report</th>
                </tr>
              </thead>
              <tbody>
                {items.map((row) => (
                  <tr key={row.scan_id}>
                    <td>
                      <code>{row.scan_id.slice(0, 8)}</code>
                    </td>
                    <td>{row.status}</td>
                    <td>{row.risk_score}/100</td>
                    <td>{row.completeness}</td>
                    <td>
                      <code>{row.findings_hash.slice(0, 12) || "—"}</code>
                    </td>
                    <td>{new Date(row.started_at).toLocaleString()}</td>
                    <td>
                      <Link to={`/scans/${row.scan_id}`}>Open</Link>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="row" style={{ marginTop: 14 }}>
            <button
              type="button"
              className="btn"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - limit))}
            >
              Previous
            </button>
            <button
              type="button"
              className="btn"
              disabled={offset + limit >= total}
              onClick={() => setOffset(offset + limit)}
            >
              Next
            </button>
          </div>
        </>
      )}
    </div>
  );
}
