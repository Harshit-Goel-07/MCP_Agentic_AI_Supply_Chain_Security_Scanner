import { useState } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";

export function LegalPage() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [exportJson, setExportJson] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const handleExport = async () => {
    setError(null);
    try {
      const data = await apiRequest<Record<string, unknown>>("/api/v1/auth/me/export");
      setExportJson(JSON.stringify(data, null, 2));
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Export failed.");
    }
  };

  const handleDelete = async () => {
    setError(null);
    try {
      await apiRequest("/api/v1/auth/me", { method: "DELETE" });
      await logout();
      navigate("/");
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Account deletion failed.");
    }
  };

  return (
    <div className="card">
      <h1>Legal, Privacy &amp; GDPR Controls</h1>
      <p className="muted">
        MCPScan collects minimal PII (account email only). API keys are stored as irreversible
        SHA-256 hashes, and scan payloads are isolated per organization.
      </p>
      {error && (
        <div role="alert" className="alert alert-error">
          {error}
        </div>
      )}
      {user?.user_id && (
        <div className="row" style={{ marginTop: 14 }}>
          <button type="button" className="btn" onClick={() => void handleExport()}>
            Export My Data (GDPR)
          </button>
          <button type="button" className="btn btn-danger" onClick={() => void handleDelete()}>
            Delete My Account
          </button>
        </div>
      )}
      {exportJson && (
        <pre className="card" style={{ marginTop: 16, overflowX: "auto" }}>
          {exportJson}
        </pre>
      )}
    </div>
  );
}
