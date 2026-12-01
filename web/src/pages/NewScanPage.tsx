import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { SAMPLE_FIXTURES } from "../fixtures/samples";

function validateManifestClient(raw: string): { valid: boolean; error: string | null } {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (e) {
    return { valid: false, error: `Invalid JSON: ${(e as Error).message}` };
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { valid: false, error: "Root JSON must be an object with a 'servers' array." };
  }
  const obj = parsed as Record<string, unknown>;
  if (!Array.isArray(obj.servers) || obj.servers.length === 0) {
    return { valid: false, error: "'servers' must be a non-empty array." };
  }
  for (const srv of obj.servers) {
    if (srv && typeof srv === "object") {
      const s = srv as Record<string, unknown>;
      if (s.command !== undefined && s.command !== null) {
        return {
          valid: false,
          error: "Public SaaS API rejects 'command'. Submit static tool definitions only.",
        };
      }
      if (Array.isArray(s.args) && s.args.length > 0) {
        return { valid: false, error: "Public SaaS API rejects non-empty 'args'." };
      }
      if (s.env && typeof s.env === "object" && Object.keys(s.env as object).length > 0) {
        return { valid: false, error: "Public SaaS API rejects non-empty 'env'." };
      }
    }
  }
  return { valid: true, error: null };
}

export function NewScanPage() {
  const navigate = useNavigate();
  const [jsonText, setJsonText] = useState(() =>
    JSON.stringify(SAMPLE_FIXTURES[0].payload, null, 2)
  );
  const [enableSemantic, setEnableSemantic] = useState(false);
  const [fieldError, setFieldError] = useState<string | null>(null);
  const [serverError, setServerError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleFileUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setJsonText(text);
    const check = validateManifestClient(text);
    setFieldError(check.error);
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setServerError(null);
    const check = validateManifestClient(jsonText);
    if (!check.valid) {
      setFieldError(check.error);
      return;
    }
    setFieldError(null);
    setBusy(true);
    try {
      const parsed = JSON.parse(jsonText) as Record<string, unknown>;
      parsed.enable_semantic = enableSemantic;
      const res = await apiRequest<{ job_id: string }>("/api/v1/jobs", {
        method: "POST",
        body: JSON.stringify(parsed),
      });
      navigate(`/jobs/${res.job_id}`);
    } catch (err) {
      setServerError(err instanceof ApiError ? err.detail : "Failed to queue scan.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card">
      <h1>New Static MCP Manifest Scan</h1>
      <p className="muted">
        Upload or paste a static MCP server manifest. Commands, arguments, and environment variables
        are strictly rejected for public API safety.
      </p>

      <div className="field">
        <span className="muted">Load documented sample fixture:</span>
        <div className="row">
          {SAMPLE_FIXTURES.map((fx) => (
            <button
              key={fx.id}
              type="button"
              className="btn"
              title={fx.description}
              onClick={() => {
                const text = JSON.stringify(fx.payload, null, 2);
                setJsonText(text);
                setFieldError(null);
                setServerError(null);
              }}
            >
              {fx.label}
            </button>
          ))}
        </div>
      </div>

      {serverError && (
        <div role="alert" className="alert alert-error">
          {serverError}
        </div>
      )}

      <form onSubmit={handleSubmit}>
        <div className="field">
          <label htmlFor="manifest-upload">Upload JSON Manifest File</label>
          <input id="manifest-upload" type="file" accept=".json,application/json" onChange={handleFileUpload} />
        </div>

        <div className="field">
          <label htmlFor="manifest-editor">Manifest JSON</label>
          <textarea
            id="manifest-editor"
            className="mono"
            rows={14}
            value={jsonText}
            onChange={(e) => {
              setJsonText(e.target.value);
              setFieldError(validateManifestClient(e.target.value).error);
            }}
          />
          {fieldError && (
            <span role="alert" className="sev-critical" style={{ fontSize: "0.85rem" }}>
              {fieldError}
            </span>
          )}
        </div>

        <div className="row" style={{ marginBottom: 16 }}>
          <input
            id="semantic-toggle"
            type="checkbox"
            style={{ width: "auto" }}
            checked={enableSemantic}
            onChange={(e) => setEnableSemantic(e.target.checked)}
          />
          <label htmlFor="semantic-toggle">Enable local TF-IDF semantic similarity analyzer</label>
        </div>

        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? "Submitting..." : "Run Static Scan"}
        </button>
      </form>
    </div>
  );
}
