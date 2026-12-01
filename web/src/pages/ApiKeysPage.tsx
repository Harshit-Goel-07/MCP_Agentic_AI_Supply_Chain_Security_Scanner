import React, { useEffect, useState } from "react";
import { ApiError, apiRequest } from "../api/client";

interface Credential {
  id: string;
  name: string;
  key_prefix: string;
  role: string;
  revoked_at: string | null;
  created_at: string;
}

export function ApiKeysPage() {
  const [items, setItems] = useState<Credential[]>([]);
  const [name, setName] = useState("");
  const [role, setRole] = useState("analyst");
  const [createdKey, setCreatedKey] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    try {
      const res = await apiRequest<{ items: Credential[] }>("/api/v1/orgs/current/credentials");
      setItems(res.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Unable to load API keys.");
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setCreatedKey(null);
    try {
      const res = await apiRequest<{ api_key: string }>("/api/v1/orgs/current/credentials", {
        method: "POST",
        body: JSON.stringify({ name, role }),
      });
      setCreatedKey(res.api_key);
      setName("");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to create API key.");
    }
  };

  const handleRevoke = async (id: string) => {
    try {
      await apiRequest(`/api/v1/orgs/current/credentials/${id}`, { method: "DELETE" });
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to revoke API key.");
    }
  };

  return (
    <div className="card">
      <h1>Organization API Keys</h1>
      <p className="muted">
        API keys are scoped to your active organization and stored as SHA-256 hashes only.
      </p>
      {error && (
        <div role="alert" className="alert alert-error">
          {error}
        </div>
      )}
      {createdKey && (
        <div className="alert alert-info">
          <strong>Copy your new API key now (shown once):</strong>{" "}
          <code>{createdKey}</code>
        </div>
      )}
      <form onSubmit={handleCreate} className="row" style={{ marginBottom: 16 }}>
        <input
          aria-label="Key name"
          placeholder="e.g. github-actions-ci"
          required
          style={{ maxWidth: 260 }}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <select
          aria-label="Key role"
          style={{ maxWidth: 160 }}
          value={role}
          onChange={(e) => setRole(e.target.value)}
        >
          <option value="viewer">viewer</option>
          <option value="analyst">analyst</option>
          <option value="admin">admin</option>
        </select>
        <button type="submit" className="btn btn-primary">
          Create API Key
        </button>
      </form>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Name</th>
              <th>Prefix</th>
              <th>Role</th>
              <th>Status</th>
              <th>Action</th>
            </tr>
          </thead>
          <tbody>
            {items.map((k) => (
              <tr key={k.id}>
                <td>{k.name}</td>
                <td>
                  <code>{k.key_prefix}...</code>
                </td>
                <td>{k.role}</td>
                <td>{k.revoked_at ? "Revoked" : "Active"}</td>
                <td>
                  {!k.revoked_at && (
                    <button type="button" className="btn btn-danger" onClick={() => void handleRevoke(k.id)}>
                      Revoke
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
