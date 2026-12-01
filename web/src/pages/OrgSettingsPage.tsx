import React, { useEffect, useState } from "react";
import { ApiError, apiRequest } from "../api/client";
import { useAuth } from "../context/AuthContext";

interface OrgSummary {
  org_id: string;
  name: string;
  role: string;
}

interface Member {
  user_id: string;
  email: string;
  role: string;
}

export function OrgSettingsPage() {
  const { user, switchOrg } = useAuth();
  const [orgs, setOrgs] = useState<OrgSummary[]>([]);
  const [members, setMembers] = useState<Member[]>([]);
  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("analyst");
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  const load = async () => {
    try {
      const myOrgs = await apiRequest<{ items: OrgSummary[] }>("/api/v1/orgs/mine");
      setOrgs(myOrgs.items);
      const mem = await apiRequest<{ items: Member[] }>("/api/v1/orgs/current/members");
      setMembers(mem.items);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load organization settings.");
    }
  };

  useEffect(() => {
    void load();
  }, [user?.org_id]);

  const handleAddMember = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);
    try {
      await apiRequest("/api/v1/orgs/current/members", {
        method: "POST",
        body: JSON.stringify({ email: inviteEmail, role: inviteRole }),
      });
      setInviteEmail("");
      setInfo("Member updated.");
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to add member.");
    }
  };

  return (
    <div className="card">
      <h1>Organization Settings</h1>
      {error && (
        <div role="alert" className="alert alert-error">
          {error}
        </div>
      )}
      {info && <div className="alert alert-info">{info}</div>}

      <div className="field">
        <label htmlFor="org-select">Active Organization</label>
        <select
          id="org-select"
          value={user?.org_id || ""}
          onChange={(e) => void switchOrg(e.target.value)}
        >
          {orgs.map((o) => (
            <option key={o.org_id} value={o.org_id}>
              {o.name} ({o.role})
            </option>
          ))}
        </select>
      </div>

      <h2>Members</h2>
      <form onSubmit={handleAddMember} className="row" style={{ marginBottom: 14 }}>
        <input
          type="email"
          required
          placeholder="Registered user email"
          style={{ maxWidth: 260 }}
          value={inviteEmail}
          onChange={(e) => setInviteEmail(e.target.value)}
        />
        <select
          style={{ maxWidth: 160 }}
          value={inviteRole}
          onChange={(e) => setInviteRole(e.target.value)}
        >
          <option value="viewer">viewer</option>
          <option value="analyst">analyst</option>
          <option value="admin">admin</option>
        </select>
        <button type="submit" className="btn btn-primary">
          Add / Update Role
        </button>
      </form>

      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Email</th>
              <th>Role</th>
            </tr>
          </thead>
          <tbody>
            {members.map((m) => (
              <tr key={m.user_id}>
                <td>{m.email}</td>
                <td>{m.role}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
