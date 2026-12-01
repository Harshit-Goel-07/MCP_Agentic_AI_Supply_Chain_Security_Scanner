import { useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";

interface JobStatus {
  job_id: string;
  status: string;
  progress: number;
  attempt_count: number;
  max_attempts: number;
  errors: string[];
  completeness: string;
  risk_score: number;
}

export function JobProgressPage() {
  const { jobId } = useParams<{ jobId: string }>();
  const navigate = useNavigate();
  const [job, setJob] = useState<JobStatus | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!jobId) return;
    let active = true;
    let timer: number | undefined;

    const poll = async () => {
      try {
        const res = await apiRequest<JobStatus>(`/api/v1/jobs/${jobId}`);
        if (!active) return;
        setJob(res);
        if (res.status === "succeeded") {
          navigate(`/scans/${jobId}`, { replace: true });
          return;
        }
        if (res.status === "queued" || res.status === "running") {
          timer = window.setTimeout(poll, 1200);
        }
      } catch (err) {
        if (active) {
          setError(err instanceof ApiError ? err.detail : "Failed to load job status.");
        }
      }
    };

    void poll();
    return () => {
      active = false;
      if (timer) window.clearTimeout(timer);
    };
  }, [jobId, navigate]);

  const handleCancel = async () => {
    if (!jobId) return;
    try {
      const res = await apiRequest<JobStatus>(`/api/v1/jobs/${jobId}/cancel`, { method: "POST" });
      setJob(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to cancel job.");
    }
  };

  if (error) {
    return (
      <div role="alert" className="alert alert-error">
        {error}
      </div>
    );
  }
  if (!job) {
    return <p className="muted">Loading job status...</p>;
  }

  return (
    <div className="card">
      <h1>Scan Job Progress</h1>
      <p>
        Job ID: <code>{job.job_id}</code>
      </p>
      <p>
        Status: <strong>{job.status}</strong> &middot; Progress: <strong>{job.progress}%</strong>{" "}
        &middot; Attempt: {job.attempt_count}/{job.max_attempts}
      </p>
      {job.errors.length > 0 && (
        <div className="alert alert-error">
          <strong>Errors:</strong>
          <ul>
            {job.errors.map((e, idx) => (
              <li key={idx}>{e}</li>
            ))}
          </ul>
        </div>
      )}
      <div className="row">
        {(job.status === "queued" || job.status === "running") && (
          <button type="button" className="btn btn-danger" onClick={handleCancel}>
            Cancel Job
          </button>
        )}
        <Link to="/history" className="btn">
          Back to History
        </Link>
      </div>
    </div>
  );
}
