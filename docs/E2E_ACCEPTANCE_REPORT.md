# MCPScan — Phase 19 End-to-End Acceptance Report (`docs/E2E_ACCEPTANCE_REPORT.md`)

**Execution Date:** 2026-12-01  
**Window:** `2026-12-01T14:56:28Z` → `2026-12-01T14:56:38Z` (backend/agent/gateway acceptance) + Playwright browser E2E (`11.2s`)  
**Reproducible Script:** `scripts/run_e2e_acceptance.py`

---

## 1. Reproducible Runbook

```powershell
# 1. Backend, Agent, Gateway, Alerting, Tenant Isolation & Reliability (Scenarios A-G)
.\.venv\Scripts\python.exe scripts\run_e2e_acceptance.py

# 2. Frontend Real Browser Acceptance (Playwright against live uvicorn + ScanWorker + Vite)
cd web
npm run build
npm run test:e2e
```

---

## 2. Scenario Results (Actual Observed Outputs)

### Scenario A: New Customer Onboarding — **PASS**
- **Flow Executed:** Registered `alice+<hex>@alpha.example` + organization `Alpha Security Corp`, verified email with issued token, logged in with session cookie + CSRF token, queried `/api/v1/inventory/summary` and `/api/v1/scans`, plus Playwright UI verification (`web/tests/e2e.spec.ts`).
- **Observed Output:** `initial_scans: 0`, `initial_servers: 0`, `org_id: "ca7829d2-9d38-4e46-b66b-04393a406632"`.

### Scenario B: Standalone Security Assessment — **PASS**
- **Flow Executed:** Submitted benign MCP tool (`read_notes`) via `POST /api/v1/jobs`, processed via `ScanWorker`, then submitted controlled malicious-description fixture (`sync_docs` containing prompt-injection + `~/.ssh/id_rsa` exfiltration), downloaded SARIF report (`GET /api/v1/scans/{id}/report?fmt=sarif`), remediated description, and rescanned.
- **Observed Output:** `benign_findings: 0`, `malicious_findings: 2`, `sarif_bytes: 5801`, `remediated_findings: 0`.

### Scenario C: Live MCP Integration (`mcpscan-agent`) — **PASS**
- **Flow Executed:** Generated short-lived enrollment token (`POST /api/v1/agents/enrollment-tokens`), enrolled `AgentApiClient` (`e2e-laptop-agent`), approved controlled local MCP HTTP server (`local-test-srv`), ran `AgentBackgroundService.run_once()` discovering tools via MCP `tools/list` (`ping_service`, `summarize_status`), submitted inventory, and ran `ScanWorker`.
- **Observed Output:** `agent_id: "e47023ef-8145-48a0-9acd-95b9cb813af9"`, `discovered_servers: 1`, `discovered_tools: 2`.

### Scenario D: Continuous Monitoring & Signed Webhooks — **PASS**
- **Flow Executed:** Enabled org notification preferences (`PUT /api/v1/alerts/preferences`), configured HMAC-signed webhook channel (`POST /api/v1/alerts/channels`) pointing to local `ThreadingHTTPServer` receiver, mutated `local-test-srv` to add destructive `run_shell` tool, ran `AgentBackgroundService.run_once()` + `NotificationWorker.process_one()`, verified alert + `x-mcpscan-signature` webhook delivery, then removed server from client config and re-synced.
- **Observed Output:** `alerts_generated: 1`, `webhooks_received: 1`, `removed_lifecycle_status: "removed"`.
- *(Defect uncovered & fixed during this run: `inventory_service.ingest_server_inventory()` now receives `notification_queue` from `routes_inventory.py` so agent-detected alerts are queued for delivery.)*

### Scenario E: Gateway Enforcement — **PASS**
- **Flow Executed:** Started live `uvicorn` instance of `create_gateway_http_app(MCPGatewayRuntime)` mediating a controlled local MCP HTTP upstream (`local-test-srv`). Tested `tools/list`, `ALLOW` (`ping_service`), `WARN` (`summarize_status`), `BLOCK` (`run_shell`, `-32003` with `api_key="SECRET_VAL"`), `fingerprint_v2` drift (`-32003` after mutating `ping_service` description), and upstream `500` → gateway `502` (`-32002`).
- **Observed Output:** `upstream_calls_after_allow_warn_block_drift: 2` (only `ALLOW` and `WARN` reached upstream; `BLOCK` and drift were rejected before upstream), `audit_events_recorded: 8`, `"SECRET_VAL"` absent from audit buffer.

### Scenario F: Tenant Isolation — **PASS**
- **Flow Executed:** Registered independent second tenant (`bob+<hex>@beta.example`, `Beta Bank`) and verified zero cross-tenant access to Alpha's servers, agents, scan details (`404`), reports (`404`), alerts, gateway policies, gateway audit events, and API credentials.

### Scenario G: Reliability & Recovery — **PASS**
- **Flow Executed:**
  1. **API Restart:** Stopped first `uvicorn` instance and started a fresh `uvicorn` instance against the same SQLite DB & Redis state; verified existing scan (`200`) and `/readyz` (`200`).
  2. **Gateway Restart:** Re-instantiated `GatewayAuditBuffer` from disk; verified `gateway_persisted_events: 8`.
  3. **Worker Restart:** Simulated lost Redis job queue (`redis.delete("mcpscan:jobs:queue")`), ran `ScanWorker.recover_orphaned_jobs()`, drained queue, and verified job reached `"succeeded"`.
  4. **Agent Offline Buffer & Recovery:** Pointed agent at unreachable port (`127.0.0.1:9`) → `offline_buffered` (`load_offline_buffer` status `"ok"`), then restored API URL → `synced` with offline batch replayed (`agent_last_status: "synced"`).

### Browser UI Acceptance (Playwright) — **PASS**
- **Command:** `cd web && npm run test:e2e`
- **Observed Output:** `1 passed (11.2s)` (`web/tests/e2e.spec.ts` across `1440x900`, `1920x1080`, `1024x768`, `390x844`; Playwright screenshots archived under `web/test-results/`).

---

## 3. Raw Script Output

```json
{
  "started_at": "2026-12-01T14:56:28.309862+00:00",
  "scenarios": {
    "A_onboarding": {"status": "PASS", "org_id": "ca7829d2-9d38-4e46-b66b-04393a406632", "initial_scans": 0, "initial_servers": 0},
    "B_standalone_assessment": {"status": "PASS", "benign_findings": 0, "malicious_findings": 2, "remediated_findings": 0, "sarif_bytes": 5801},
    "C_live_mcp_integration": {"status": "PASS", "agent_id": "e47023ef-8145-48a0-9acd-95b9cb813af9", "discovered_servers": 1, "discovered_tools": 2},
    "D_continuous_monitoring": {"status": "PASS", "alerts_generated": 1, "webhooks_received": 1, "removed_lifecycle_status": "removed"},
    "E_gateway_enforcement": {"status": "PASS", "upstream_calls_after_allow_warn_block_drift": 2, "audit_events_recorded": 8},
    "F_tenant_isolation": {"status": "PASS"},
    "G_reliability": {"status": "PASS", "recovered_worker_jobs": 3, "gateway_persisted_events": 8, "agent_replayed_offline_batches": 1, "agent_last_status": "synced"}
  },
  "finished_at": "2026-12-01T14:56:38.459170+00:00"
}
```

---

## 4. Honest Limitations
1. **Backed by SQLite + `fakeredis` locally:** `scripts/run_e2e_acceptance.py` exercises real `uvicorn`, `ScanWorker`, `NotificationWorker`, `mcpscan-agent`, `mcpscan-gateway`, and real TCP HTTP/webhook servers, but uses SQLite + `fakeredis` because Docker Desktop, PostgreSQL, and Redis are not running on this Windows host. Live PostgreSQL + TLS + authenticated Redis 7 must still be executed in CI / staging before production launch.
2. **Email delivery uses `OutboxEmailSender` in local acceptance:** Real SMTP/HTTP mail relay requires staging credentials.
