import { useEffect, useState } from "react";
import {
  Bell,
  CheckCircle2,
  Clock,
  EyeOff,
  RotateCcw,
  Search,
  Send,
  ShieldAlert,
  Trash2,
  X,
} from "lucide-react";
import { Link } from "react-router-dom";
import { ApiError, apiRequest } from "../api/client";
import { SeverityBadge, StatusBadge } from "../components/ui/Badges";
import { EmptyState, PageSkeleton } from "../components/ui/StateViews";
import { useToast } from "../components/ui/ToastContext";

interface AlertItem {
  alert_id: string;
  server_id: string | null;
  agent_id: string | null;
  scan_id: string | null;
  alert_type: string;
  severity: string;
  status: string;
  correlation_key: string | null;
  occurrence_count: number;
  last_seen_at: string;
  title: string;
  message: string;
  evidence: Record<string, unknown>;
  source: string;
  created_at: string;
}

interface AlertHistoryItem {
  history_id: string;
  action: string;
  from_status: string | null;
  to_status: string | null;
  actor_label: string;
  note: string;
  created_at: string;
}

interface DeliveryItem {
  delivery_id: string;
  alert_id: string | null;
  channel_id: string;
  channel_type: string;
  status: string;
  attempt_count: number;
  max_attempts: number;
  http_status: number | null;
  error_message: string | null;
  delivered_at: string | null;
  created_at: string;
}

interface AlertDetail extends AlertItem {
  history: AlertHistoryItem[];
  deliveries: DeliveryItem[];
}

interface NotificationPrefs {
  notifications_enabled: boolean;
  min_severity: string;
  digest_mode: string;
  notify_on_events: string[];
}

interface ChannelItem {
  channel_id: string;
  name: string;
  channel_type: string;
  enabled: boolean;
  min_severity: string;
  secret_preview: string | null;
  config: Record<string, unknown>;
  created_at: string;
}

export function AlertsPage() {
  const { pushToast } = useToast();
  const [tab, setTab] = useState<"alerts" | "integrations">("alerts");
  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [total, setTotal] = useState(0);
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [typeFilter, setTypeFilter] = useState("");
  const [search, setSearch] = useState("");
  const [rangeFilter, setRangeFilter] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [drawerAlert, setDrawerAlert] = useState<AlertDetail | null>(null);
  const [actionNote, setActionNote] = useState("");

  const [prefs, setPrefs] = useState<NotificationPrefs>({
    notifications_enabled: false,
    min_severity: "high",
    digest_mode: "immediate",
    notify_on_events: [],
  });
  const [channels, setChannels] = useState<ChannelItem[]>([]);
  const [deliveries, setDeliveries] = useState<DeliveryItem[]>([]);
  const [chName, setChName] = useState("");
  const [chType, setChType] = useState<"email" | "slack" | "webhook">("webhook");
  const [chSeverity, setChSeverity] = useState("high");
  const [chRecipients, setChRecipients] = useState("");
  const [chUrl, setChUrl] = useState("");
  const [chSecret, setChSecret] = useState("");

  const loadAlerts = async () => {
    setLoading(true);
    setError(null);
    try {
      const p = new URLSearchParams({ limit: "50" });
      if (statusFilter) p.set("status", statusFilter);
      if (severityFilter) p.set("severity", severityFilter);
      if (typeFilter) p.set("alert_type", typeFilter);
      if (search.trim()) p.set("search", search.trim());
      if (rangeFilter) {
        const hours = Number(rangeFilter);
        if (hours > 0) {
          p.set("since", new Date(Date.now() - hours * 3600_000).toISOString());
        }
      }
      const res = await apiRequest<{ items: AlertItem[]; total: number }>(`/api/v1/alerts?${p.toString()}`);
      setAlerts(res.items);
      setTotal(res.total);
    } catch (err) {
      setError(err instanceof ApiError ? err.detail : "Failed to load alerts.");
    } finally {
      setLoading(false);
    }
  };

  const loadIntegrations = async () => {
    try {
      const [prefRes, chRes, delRes] = await Promise.all([
        apiRequest<NotificationPrefs>("/api/v1/alerts/preferences"),
        apiRequest<{ items: ChannelItem[] }>("/api/v1/alerts/channels"),
        apiRequest<{ items: DeliveryItem[] }>("/api/v1/alerts/deliveries"),
      ]);
      setPrefs(prefRes);
      setChannels(chRes.items);
      setDeliveries(delRes.items);
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to load integrations.", "error");
    }
  };

  useEffect(() => {
    void loadAlerts();
  }, [statusFilter, severityFilter, typeFilter, rangeFilter]);

  useEffect(() => {
    if (tab === "integrations") {
      void loadIntegrations();
    }
  }, [tab]);

  const openDrawer = async (alertId: string) => {
    try {
      const detail = await apiRequest<AlertDetail>(`/api/v1/alerts/${alertId}`);
      setDrawerAlert(detail);
      setActionNote("");
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to load alert details.", "error");
    }
  };

  const act = async (alertId: string, action: "acknowledge" | "resolve" | "suppress" | "reopen", note = "") => {
    try {
      await apiRequest(`/api/v1/alerts/${alertId}/${action}`, {
        method: "POST",
        body: JSON.stringify({ note }),
      });
      pushToast(`Alert updated (${action}).`, "success");
      await loadAlerts();
      if (drawerAlert?.alert_id === alertId) {
        await openDrawer(alertId);
      }
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to update alert.", "error");
    }
  };

  const savePrefs = async () => {
    try {
      const updated = await apiRequest<NotificationPrefs>("/api/v1/alerts/preferences", {
        method: "PUT",
        body: JSON.stringify(prefs),
      });
      setPrefs(updated);
      pushToast("Notification preferences saved.", "success");
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to save preferences.", "error");
    }
  };

  const createChannel = async () => {
    try {
      await apiRequest("/api/v1/alerts/channels", {
        method: "POST",
        body: JSON.stringify({
          name: chName,
          channel_type: chType,
          min_severity: chSeverity,
          recipients: chType === "email" ? chRecipients.split(",").map((s) => s.trim()).filter(Boolean) : [],
          webhook_url: chType !== "email" ? chUrl : undefined,
          signing_secret: chType === "webhook" ? chSecret : undefined,
        }),
      });
      setChName("");
      setChRecipients("");
      setChUrl("");
      setChSecret("");
      pushToast("Notification channel created.", "success");
      await loadIntegrations();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to create channel.", "error");
    }
  };

  const testChannel = async (channelId: string) => {
    try {
      const d = await apiRequest<DeliveryItem>(`/api/v1/alerts/channels/${channelId}/test`, { method: "POST" });
      pushToast(`Test delivery status: ${d.status}`, d.status === "delivered" || d.status === "queued" ? "success" : "error");
      await loadIntegrations();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to test channel.", "error");
    }
  };

  const deleteChannel = async (channelId: string) => {
    try {
      await apiRequest(`/api/v1/alerts/channels/${channelId}`, { method: "DELETE" });
      pushToast("Channel deleted.", "success");
      await loadIntegrations();
    } catch (err) {
      pushToast(err instanceof ApiError ? err.detail : "Failed to delete channel.", "error");
    }
  };

  if (loading && tab === "alerts") return <PageSkeleton rows={5} />;

  return (
    <div>
      <div className="page-header">
        <div>
          <h1 className="page-title">Alerts &amp; Incidents ({total})</h1>
          <p className="page-desc">
            Correlated security alerts, investigation timeline, and signed notification integrations.
          </p>
        </div>
        <div className="row">
          <button
            type="button"
            className={`btn btn-sm ${tab === "alerts" ? "btn-primary" : ""}`}
            onClick={() => setTab("alerts")}
          >
            <ShieldAlert size={14} /> Alerts
          </button>
          <button
            type="button"
            className={`btn btn-sm ${tab === "integrations" ? "btn-primary" : ""}`}
            onClick={() => setTab("integrations")}
          >
            <Bell size={14} /> Notification Integrations
          </button>
        </div>
      </div>

      {error && <div role="alert" className="alert alert-error">{error}</div>}

      {tab === "alerts" ? (
        <>
          <div className="card" style={{ marginBottom: 16 }}>
            <div className="row" style={{ flexWrap: "wrap", gap: 10 }}>
              <div className="row" style={{ flex: "1 1 220px" }}>
                <Search size={15} className="muted" />
                <input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && void loadAlerts()}
                  placeholder="Search title, source, message..."
                />
                <button type="button" className="btn btn-sm" onClick={() => void loadAlerts()}>
                  Search
                </button>
              </div>
              <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} style={{ maxWidth: 160 }}>
                <option value="">All statuses</option>
                <option value="open">Open</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="resolved">Resolved</option>
                <option value="suppressed">Suppressed</option>
              </select>
              <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} style={{ maxWidth: 160 }}>
                <option value="">All severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
              </select>
              <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)} style={{ maxWidth: 190 }}>
                <option value="">All event types</option>
                <option value="high_severity_finding">Findings</option>
                <option value="policy_violation">Policy Violations</option>
                <option value="suspicious_new_tool">High-Risk Tool Added</option>
                <option value="tool_modified">Tool Modified</option>
                <option value="tool_removed">Tool Removed</option>
                <option value="agent_disconnected">Agent Disconnected</option>
                <option value="discovery_failure">Discovery Failure</option>
              </select>
              <select value={rangeFilter} onChange={(e) => setRangeFilter(e.target.value)} style={{ maxWidth: 150 }}>
                <option value="">All time</option>
                <option value="24">Last 24h</option>
                <option value="168">Last 7d</option>
                <option value="720">Last 30d</option>
              </select>
            </div>
          </div>

          <div className="card">
            {alerts.length === 0 ? (
              <EmptyState
                title="No matching security alerts"
                description="Alerts appear automatically for critical findings, risky tool changes, policy violations, and agent disconnections."
                icon={<ShieldAlert size={28} />}
              />
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Severity</th>
                      <th>Status</th>
                      <th>Alert</th>
                      <th>Count</th>
                      <th>Type / Source</th>
                      <th>Last Seen</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {alerts.map((a) => (
                      <tr key={a.alert_id} style={{ cursor: "pointer" }} onClick={() => void openDrawer(a.alert_id)}>
                        <td><SeverityBadge severity={a.severity} /></td>
                        <td><StatusBadge status={a.status} /></td>
                        <td>
                          <div style={{ fontWeight: 600 }}>{a.title}</div>
                          <div className="muted" style={{ fontSize: 12 }}>{a.message}</div>
                          {a.scan_id && (
                            <Link to={`/scans/${a.scan_id}`} style={{ fontSize: 12 }} onClick={(e) => e.stopPropagation()}>
                              View scan report
                            </Link>
                          )}
                        </td>
                        <td className="mono">{a.occurrence_count}x</td>
                        <td>
                          <div className="mono" style={{ fontSize: 12 }}>{a.alert_type}</div>
                          <div className="muted" style={{ fontSize: 12 }}>{a.source}</div>
                        </td>
                        <td className="muted" style={{ fontSize: 12 }}>{new Date(a.last_seen_at).toLocaleString()}</td>
                        <td onClick={(e) => e.stopPropagation()}>
                          <div className="row">
                            {a.status === "open" && (
                              <button type="button" className="btn btn-sm" onClick={() => void act(a.alert_id, "acknowledge")}>
                                Acknowledge
                              </button>
                            )}
                            {a.status !== "resolved" && (
                              <button type="button" className="btn btn-sm" onClick={() => void act(a.alert_id, "resolve")}>
                                <CheckCircle2 size={13} /> Resolve
                              </button>
                            )}
                            {a.status !== "suppressed" && (
                              <button type="button" className="btn btn-sm" onClick={() => void act(a.alert_id, "suppress")}>
                                <EyeOff size={13} /> Suppress
                              </button>
                            )}
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      ) : (
        <div className="grid-2" style={{ gap: 16 }}>
          <div className="card">
            <h2 style={{ fontSize: 16, marginBottom: 8 }}>Organization Notification Preferences</h2>
            <p className="muted" style={{ fontSize: 13, marginBottom: 12 }}>
              External notifications remain disabled until explicitly opted in by an organization administrator.
            </p>
            <label className="row" style={{ gap: 8, marginBottom: 12 }}>
              <input
                type="checkbox"
                checked={prefs.notifications_enabled}
                onChange={(e) => setPrefs({ ...prefs, notifications_enabled: e.target.checked })}
              />
              <span>Enable outbound alert notifications</span>
            </label>
            <div className="row" style={{ gap: 10, marginBottom: 12 }}>
              <select value={prefs.min_severity} onChange={(e) => setPrefs({ ...prefs, min_severity: e.target.value })}>
                <option value="critical">Critical only</option>
                <option value="high">High &amp; Critical</option>
                <option value="medium">Medium+</option>
                <option value="low">Low+</option>
              </select>
              <select value={prefs.digest_mode} onChange={(e) => setPrefs({ ...prefs, digest_mode: e.target.value })}>
                <option value="immediate">Immediate</option>
                <option value="hourly">Hourly</option>
                <option value="daily">Daily</option>
              </select>
              <button type="button" className="btn btn-primary btn-sm" onClick={() => void savePrefs()}>
                Save Preferences
              </button>
            </div>

            <h3 style={{ fontSize: 14, marginTop: 18, marginBottom: 8 }}>Add Notification Channel</h3>
            <div style={{ display: "grid", gap: 8 }}>
              <input placeholder="Channel name (e.g. SecOps Webhook)" value={chName} onChange={(e) => setChName(e.target.value)} />
              <div className="row" style={{ gap: 8 }}>
                <select value={chType} onChange={(e) => setChType(e.target.value as "email" | "slack" | "webhook")}>
                  <option value="webhook">Signed Webhook (HMAC)</option>
                  <option value="slack">Slack Incoming Webhook</option>
                  <option value="email">Email</option>
                </select>
                <select value={chSeverity} onChange={(e) => setChSeverity(e.target.value)}>
                  <option value="critical">Critical</option>
                  <option value="high">High+</option>
                  <option value="medium">Medium+</option>
                </select>
              </div>
              {chType === "email" ? (
                <input
                  placeholder="Recipients (comma-separated emails)"
                  value={chRecipients}
                  onChange={(e) => setChRecipients(e.target.value)}
                />
              ) : (
                <>
                  <input placeholder="Webhook URL (HTTPS)" value={chUrl} onChange={(e) => setChUrl(e.target.value)} />
                  {chType === "webhook" && (
                    <input
                      type="password"
                      placeholder="HMAC signing secret"
                      value={chSecret}
                      onChange={(e) => setChSecret(e.target.value)}
                    />
                  )}
                </>
              )}
              <button type="button" className="btn btn-primary btn-sm" onClick={() => void createChannel()}>
                Add Channel
              </button>
            </div>
          </div>

          <div className="card">
            <h2 style={{ fontSize: 16, marginBottom: 8 }}>Configured Channels ({channels.length})</h2>
            {channels.length === 0 ? (
              <p className="muted" style={{ fontSize: 13 }}>No notification channels configured yet.</p>
            ) : (
              <div className="table-wrap" style={{ marginBottom: 16 }}>
                <table>
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Type</th>
                      <th>Target</th>
                      <th>Actions</th>
                    </tr>
                  </thead>
                  <tbody>
                    {channels.map((c) => (
                      <tr key={c.channel_id}>
                        <td>{c.name}</td>
                        <td className="mono">{c.channel_type}</td>
                        <td className="mono" style={{ fontSize: 12 }}>{c.secret_preview || "-"}</td>
                        <td>
                          <div className="row">
                            <button type="button" className="btn btn-sm" onClick={() => void testChannel(c.channel_id)}>
                              <Send size={12} /> Test
                            </button>
                            <button type="button" className="btn btn-sm" onClick={() => void deleteChannel(c.channel_id)}>
                              <Trash2 size={12} />
                            </button>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}

            <h3 style={{ fontSize: 14, marginBottom: 8 }}>Recent Delivery Diagnostics ({deliveries.length})</h3>
            {deliveries.length === 0 ? (
              <p className="muted" style={{ fontSize: 13 }}>No notification deliveries recorded yet.</p>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th>Channel</th>
                      <th>Status</th>
                      <th>Attempts</th>
                      <th>Diagnostic</th>
                    </tr>
                  </thead>
                  <tbody>
                    {deliveries.map((d) => (
                      <tr key={d.delivery_id}>
                        <td className="mono">{d.channel_type}</td>
                        <td><StatusBadge status={d.status} /></td>
                        <td className="mono">{d.attempt_count}/{d.max_attempts}</td>
                        <td className="muted" style={{ fontSize: 12 }}>
                          {d.error_message || (d.http_status ? `HTTP ${d.http_status}` : "OK")}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {drawerAlert && (
        <div
          role="dialog"
          aria-label="Alert investigation drawer"
          style={{
            position: "fixed",
            inset: 0,
            background: "rgba(0,0,0,0.55)",
            display: "flex",
            justifyContent: "flex-end",
            zIndex: 60,
          }}
          onClick={() => setDrawerAlert(null)}
        >
          <div
            className="card"
            style={{
              width: "min(540px, 95vw)",
              height: "100%",
              overflowY: "auto",
              borderRadius: 0,
              padding: 20,
            }}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="row" style={{ justifyContent: "space-between", marginBottom: 12 }}>
              <div className="row" style={{ gap: 8 }}>
                <SeverityBadge severity={drawerAlert.severity} />
                <StatusBadge status={drawerAlert.status} />
                <span className="mono muted" style={{ fontSize: 12 }}>{drawerAlert.occurrence_count} occurrences</span>
              </div>
              <button type="button" className="btn btn-sm" onClick={() => setDrawerAlert(null)} aria-label="Close drawer">
                <X size={15} />
              </button>
            </div>

            <h2 style={{ fontSize: 18, marginBottom: 6 }}>{drawerAlert.title}</h2>
            <p className="muted" style={{ fontSize: 13, marginBottom: 14 }}>{drawerAlert.message}</p>

            <div style={{ marginBottom: 14 }}>
              <input
                placeholder="Investigation note (optional)..."
                value={actionNote}
                onChange={(e) => setActionNote(e.target.value)}
                style={{ marginBottom: 8 }}
              />
              <div className="row" style={{ gap: 8, flexWrap: "wrap" }}>
                {drawerAlert.status === "open" && (
                  <button type="button" className="btn btn-sm" onClick={() => void act(drawerAlert.alert_id, "acknowledge", actionNote)}>
                    Acknowledge
                  </button>
                )}
                {drawerAlert.status !== "resolved" && (
                  <button type="button" className="btn btn-primary btn-sm" onClick={() => void act(drawerAlert.alert_id, "resolve", actionNote)}>
                    <CheckCircle2 size={13} /> Resolve
                  </button>
                )}
                {drawerAlert.status !== "suppressed" && (
                  <button type="button" className="btn btn-sm" onClick={() => void act(drawerAlert.alert_id, "suppress", actionNote)}>
                    <EyeOff size={13} /> Suppress
                  </button>
                )}
                {drawerAlert.status !== "open" && (
                  <button type="button" className="btn btn-sm" onClick={() => void act(drawerAlert.alert_id, "reopen", actionNote)}>
                    <RotateCcw size={13} /> Reopen
                  </button>
                )}
              </div>
            </div>

            <h3 style={{ fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5, marginBottom: 6 }}>Evidence</h3>
            <pre className="code-block" style={{ fontSize: 12, marginBottom: 14 }}>
              {JSON.stringify(drawerAlert.evidence, null, 2)}
            </pre>

            <h3 style={{ fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5, marginBottom: 6 }}>
              <Clock size={13} /> Alert History ({drawerAlert.history.length})
            </h3>
            <div style={{ display: "grid", gap: 8, marginBottom: 14 }}>
              {drawerAlert.history.map((h) => (
                <div key={h.history_id} style={{ borderLeft: "2px solid var(--border)", paddingLeft: 10 }}>
                  <div style={{ fontSize: 13, fontWeight: 600 }}>
                    {h.action} {h.to_status ? `→ ${h.to_status}` : ""}
                  </div>
                  <div className="muted" style={{ fontSize: 12 }}>
                    {h.actor_label} • {new Date(h.created_at).toLocaleString()}
                  </div>
                  {h.note && <div style={{ fontSize: 12 }}>{h.note}</div>}
                </div>
              ))}
            </div>

            <h3 style={{ fontSize: 13, textTransform: "uppercase", letterSpacing: 0.5, marginBottom: 6 }}>
              Notification Deliveries ({drawerAlert.deliveries.length})
            </h3>
            {drawerAlert.deliveries.length === 0 ? (
              <p className="muted" style={{ fontSize: 12 }}>No outbound notifications dispatched for this alert.</p>
            ) : (
              <div style={{ display: "grid", gap: 6 }}>
                {drawerAlert.deliveries.map((d) => (
                  <div key={d.delivery_id} className="row" style={{ justifyContent: "space-between", fontSize: 12 }}>
                    <span className="mono">{d.channel_type}</span>
                    <StatusBadge status={d.status} />
                    <span className="muted">{d.error_message || `HTTP ${d.http_status ?? "-"}`}</span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
