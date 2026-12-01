# MCPScan SaaS Production Deployment & Operations Runbook

> [!IMPORTANT]
> **Production Launch Sign-Off Gate:** Production deployment requires explicit human security & operations sign-off after staging verification of migrations, backup/restore, TLS, and rollback.

## 1. Environment Variables & Secret Injection
Store all secrets in your cloud secret manager (never commit `.env` or secrets to git):
- `MCPSCAN_DATABASE_URL`: `postgresql+psycopg://<user>:<pass>@<host>:5432/mcpscan?sslmode=require`
- `MCPSCAN_REDIS_URL`: `rediss://:<pass>@<host>:6379/0`
- `MCPSCAN_COOKIE_SECURE`: `"true"`
- `MCPSCAN_ALLOW_REMOTE_LLM`: `"false"`
- `MCPSCAN_TRUSTED_HOSTS`: `'["scan.example.com"]'`
- `MCPSCAN_CORS_ALLOWED_ORIGINS`: `'["https://scan.example.com"]'`
- `MCPSCAN_DOMAIN`: `scan.example.com`

## 2. DNS & HTTPS Setup
1. Point an `A` / `AAAA` (or `CNAME`) record for `scan.example.com` to your edge load balancer / Caddy host.
2. Deploy with `deploy/docker-compose.prod.yml` (Caddy automatically provisions Let's Encrypt TLS and enforces `max_size 1MB` + HSTS) or `deploy/k8s/mcpscan-prod.yaml` behind an HTTPS Ingress.

## 3. Database Migration Procedure
```powershell
# Run migrations before rolling out new API/worker replicas
$env:MCPSCAN_DATABASE_URL = "<prod-db-url>"
.\.venv\Scripts\alembic.exe upgrade head
```

## 4. Backup & Restore Verification
```bash
# Daily logical backup (run from trusted ops host on data_net)
pg_dump "$MCPSCAN_DATABASE_URL" --format=custom --file="mcpscan_$(date +%F).dump"

# Restore drill into staging DB
pg_restore --clean --if-exists --dbname="$STAGING_DATABASE_URL" mcpscan_backup.dump
alembic upgrade head
```

## 5. Failed Deploy Rollback Procedure
1. **Application Rollback:** Re-deploy the previous immutable container digest (`docker compose -f deploy/docker-compose.prod.yml pull && docker compose up -d` or `kubectl rollout undo deployment/mcpscan-api deployment/mcpscan-worker -n mcpscan`).
2. **Schema Rollback (only if incompatible):** Run `alembic downgrade -1` after stopping API/worker replicas.
3. **Verify:** Check `GET /healthz` (`200`), `GET /readyz` (`200`), and `GET /metrics`.

## 6. Observability, Alerts & Incident Logging
- **Probes:** `/healthz` (liveness), `/readyz` (DB + Redis readiness, `503` on failure), `/metrics` (Prometheus).
- **Recommended Alerts:**
  - `readyz` non-200 for > 1 minute
  - `mcpscan_http_requests_total{status=~"5.."}` rate > 1% over 5 minutes
  - Redis DLQ length (`LLEN mcpscan:jobs:dlq`) > 0
- **Incident Logging:** All API errors emit redacted JSON logs with `request_id`; security actions emit `audit_events` rows per organization.


## 7. Phase 09 Agent & Inventory Operations
- **Database Migration:** `0004_inventory_and_agents` adds `mcp_agents`, `mcp_servers`, `mcp_server_connections`, `mcp_tools`, `mcp_tool_versions`, `mcp_inventory_snapshots`, and `mcp_discovery_runs` (rollback via `alembic downgrade 0003_suppressions`).
- **Agent Credential Hygiene:** Enrollment tokens expire within 1–60 minutes and are single-use; agent credentials are stored as SHA-256 hashes and can be rotated (`POST /api/v1/agents/rotate-credential`) or immediately revoked (`POST /api/v1/agents/{agent_id}/revoke`).
- **Phase 09.1 Migration:** `0005_remediation_identity_alerts` updates `mcp_servers` (`instance_key`, `config_fingerprint`, `logical_group`), `mcp_tools`/`mcp_tool_versions` (`fingerprint_version`, `title`, `output_schema_json`, `annotations_json`), `scan_jobs.inventory_server_id`, and creates `security_alerts` (rollback via `alembic downgrade 0004_inventory_and_agents`).
- **Alert & Notification Delivery:** Alerts are persisted in-app (`GET /api/v1/alerts`) and dispatched asynchronously by `notification-worker` (`python -m mcpscan.notifications`) via Email (`smtp`/`http`), Slack, and HMAC-signed webhooks with retries and `mcpscan:notifications:dlq` dead-letter handling.

## 8. Hosting Options

### Option A: Low-Cost Initial Public Beta Hosting
- **Topology:** Single hardened VM (`deploy/docker-compose.prod.yml`) running Caddy (auto-HTTPS + HSTS), `api`, `worker`, `notification-worker`, PostgreSQL 16, and Redis 7 on an internal `data_net` (no public DB/Redis ports).
- **Cost & Sizing:** 2 vCPU / 4 GB RAM VM + daily off-host `pg_dump` backups (~USD 20–40/month).

### Option B: Scalable Enterprise Deployment
- **Topology:** Kubernetes (`deploy/k8s/mcpscan-prod.yaml`) with horizontal `api`, `worker`, and `notification-worker` replicas, Managed PostgreSQL with TLS (`sslmode=require`) + automated PITR backups, Managed Redis with AUTH + TLS (`rediss://`), HTTPS Ingress + WAF, and external secret manager (AWS Secrets Manager / Vault).
- **Customer Boundary:** Customers run `mcpscan-agent` (`AGENT_SETUP.md`) and optional `mcpscan-gateway` (`GATEWAY_SETUP.md`) inside their own infrastructure.
