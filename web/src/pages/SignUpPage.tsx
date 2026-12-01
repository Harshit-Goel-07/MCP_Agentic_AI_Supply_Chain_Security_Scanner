import React, { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";

export function SignUpPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [orgName, setOrgName] = useState("");
  const [verifyToken, setVerifyToken] = useState("");
  const [step, setStep] = useState<"register" | "verify">("register");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      const res = await apiRequest<{
        message: string;
        dev_verification_token?: string;
      }>("/api/v1/auth/register", {
        method: "POST",
        body: JSON.stringify({
          email,
          password,
          organization_name: orgName,
        }),
      });
      setInfo(res.message);
      if (res.dev_verification_token) {
        setVerifyToken(res.dev_verification_token);
      }
      setStep("verify");
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Registration failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleVerify = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setBusy(true);
    try {
      await apiRequest("/api/v1/auth/verify-email", {
        method: "POST",
        body: JSON.stringify({ token: verifyToken }),
      });
      await login(email, password);
      navigate("/onboarding");
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Email verification failed.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card" style={{ maxWidth: 480, margin: "0 auto" }}>
      <h1>{step === "register" ? "Create your MCPScan account" : "Verify your email"}</h1>
      {error && (
        <div role="alert" className="alert alert-error">
          {error}
        </div>
      )}
      {info && <div className="alert alert-info">{info}</div>}

      {step === "register" ? (
        <form onSubmit={handleRegister}>
          <div className="field">
            <label htmlFor="signup-email">Work Email</label>
            <input
              id="signup-email"
              type="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="signup-org">Organization Name</label>
            <input
              id="signup-org"
              type="text"
              required
              minLength={2}
              value={orgName}
              onChange={(e) => setOrgName(e.target.value)}
            />
          </div>
          <div className="field">
            <label htmlFor="signup-password">Password (min 12 chars)</label>
            <input
              id="signup-password"
              type="password"
              required
              minLength={12}
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Creating account..." : "Create account"}
          </button>
        </form>
      ) : (
        <form onSubmit={handleVerify}>
          <div className="field">
            <label htmlFor="verify-token">Verification Token</label>
            <input
              id="verify-token"
              type="text"
              required
              value={verifyToken}
              onChange={(e) => setVerifyToken(e.target.value)}
            />
          </div>
          <button type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? "Verifying..." : "Verify & Continue"}
          </button>
        </form>
      )}
      <p className="muted" style={{ marginTop: 14 }}>
        Already have an account? <Link to="/signin">Sign in</Link>
      </p>
    </div>
  );
}
