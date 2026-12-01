import React, { useEffect, useState } from "react";
import { ApiError, apiRequest } from "../api/client";

interface ScanOption {
  scan_id: string;
  status: string;
  risk_score: number;
  started_at: string;
}

interface DiffResult {
  risk_score_delta: number;
  explanation: string;
  counts: { new: number; resolved: number; unchanged: number; drift: number };
  new_findings: Array<{ rule_id: string; severity: string; title: string; tool?: string }>;
  resolved_findings: Array<{ rule_id: string; severity: string; title: string; tool?: string }>;
}

export function ComparePage() {
  const [scans, setScans] = useState<ScanOption[]>([]);
  const [baseId, setBaseId] = useState("");
  const [headId, setHeadId] = useState("");
  const [diff, setDiff] = useState<DiffResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    void (async () => {
      try {
        const res = await apiRequest<{ items: ScanOption[] }>("/api/v1/scans?limit=50");
        const completed = res.items.filter((i) => i.status === "succeeded" || i.status === "completed");
        setScans(completed);
        if (completed.length >= 2) {
          setBaseId(completed[1].scan_id);
          setHeadId(completed[0].scan_id);
        }
      } catch (err) {
        setError(err instanceof ApiError ? err.detail : "Failed to load scans.");
      }
    })();
  }, []);

  const handleCompare = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res = await apiRequest<DiffResult>("/api/v1/scans/diff", {
        method: "POST",
        body: JSON.stringify({ base_scan_id: baseId, head_scan_id: headId }),
      });
      setDiff(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Diff failed.");
    }
  };

  return (
    <div className="card">
      <h1>Compare Scans</h1>
      {error && (
        <div role="alert" className="alert alert-error">
          {error}
        </div>
      )}
      {scans.length < 2 ? (
        <p className="muted">Run at least two completed scans to compare findings over time.</p>
      ) : (
        <form onSubmit={handleCompare}>
          <div className="row" style={{ marginBottom: 14 }}>
            <div className="field" style={{ flex: 1 }}>
              <label htmlFor="base-scan">Base Scan</label>
              <select id="base-scan" value={baseId} onChange={(e) => setBaseId(e.target.value)}>
                {scans.map((s) => (
                  <option key={s.scan_id} value={s.scan_id}>
                    {s.scan_id.slice(0, 8)} (risk {s.risk_score})
                  </option>
                ))}
              </select>
            </div>
            <div className="field" style={{ flex: 1 }}>
              <label htmlFor="head-scan">Head Scan</label>
              <select id="head-scan" value={headId} onChange={(e) => setHeadId(e.target.value)}>
                {scans.map((s) => (
                  <option key={s.scan_id} value={s.scan_id}>
                    {s.scan_id.slice(0, 8)} (risk {s.risk_score})
                  </option>
                ))}
              </select>
            </div>
          </div>
          <button type="submit" className="btn btn-primary">
            Compare
          </button>
        </form>
      )}

      {diff && (
        <div style={{ marginTop: 20 }}>
          <div className="alert alert-info">{diff.explanation}</div>
          <h3>New Findings ({diff.counts.new})</h3>
          {diff.new_findings.length === 0 ? (
            <p className="muted">None</p>
          ) : (
            <ul>
              {diff.new_findings.map((f, i) => (
                <li key={i}>
                  <span className={`badge sev-${f.severity}`}>{f.severity}</span>{" "}
                  <code>{f.rule_id}</code> {f.title} ({f.tool || "—"})
                </li>
              ))}
            </ul>
          )}
          <h3>Resolved Findings ({diff.counts.resolved})</h3>
          {diff.resolved_findings.length === 0 ? (
            <p className="muted">None</p>
          ) : (
            <ul>
              {diff.resolved_findings.map((f, i) => (
                <li key={i}>
                  <code>{f.rule_id}</code> {f.title}
                </li>
              ))}
            </ul>
          )}
        </div>
      )}
    </div>
  );
}
