# MCPScan Troubleshooting Guide (`TROUBLESHOOTING.md`)

---

## 1. Local Login / Cookie Issues (`401 Authentication required`)
- **Symptom:** Login returns `200 OK`, but subsequent API requests return `401`.
- **Cause:** `MCPSCAN_COOKIE_SECURE=true` is set while accessing `http://127.0.0.1` without HTTPS.
- **Fix (local HTTP only):** Set `MCPSCAN_COOKIE_SECURE=false` in development. Never set `false` in production.

## 2. Production Startup Fails Immediately (`ValidationError`)
- **Symptom:** App refuses to start when `MCPSCAN_ENVIRONMENT=production`.
- **Cause:** Fail-fast production guards require:
  - `MCPSCAN_DATABASE_URL` (PostgreSQL)
  - `MCPSCAN_REDIS_URL` with password (`redis://:password@host:6379/0` or `rediss://...`)
  - `MCPSCAN_COOKIE_SECURE=true`
  - `MCPSCAN_DEV_RETURN_EMAIL_TOKENS=false`
  - `MCPSCAN_EMAIL_PROVIDER=smtp` or `http` (never `null`)
  - `MCPSCAN_TRUSTED_HOSTS` with explicit hostnames (never `["*"]`)

## 3. Windows `EPERM: operation not permitted, mkdir` or Socket Errors
- **Symptom:** `npm ci` or Playwright/HTTP tests fail transiently in restricted environments.
- **Fix:** Ensure Node 22+ is installed, close stale node/python processes locking `.venv` or `web/node_modules`, and run from an elevated/standard local shell if binding `127.0.0.1` ports.

## 4. Alerts Created But Webhooks / Emails Not Delivered
- **Check 1:** Verify **Organization Notification Preferences** are enabled (`PUT /api/v1/alerts/preferences` or toggle in `/alerts` -> Notification Integrations) and `min_severity` matches.
- **Check 2:** Ensure `python -m mcpscan.notifications` (`notification-worker` in Docker Compose) is running and connected to Redis + PostgreSQL.
- **Check 3:** In local dev without public DNS webhooks, set `MCPSCAN_ALLOW_PRIVATE_WEBHOOKS=true` only for local testing.

## 5. Agent `ApprovalDriftError` After Updating an MCP Server
- **Cause:** The approved executable binary, script, or config fingerprint changed.
- **Fix:** Inspect the diff, then re-run `mcpscan-agent approve` to record the new trusted fingerprint.

## 6. `/readyz` Returns `503 Service Unavailable`
- **Cause:** PostgreSQL or Redis is unreachable or failing authentication.
- **Fix:** Check `docker compose ps` / `docker compose logs postgres redis` and verify `MCPSCAN_DATABASE_URL` and `MCPSCAN_REDIS_URL`.
