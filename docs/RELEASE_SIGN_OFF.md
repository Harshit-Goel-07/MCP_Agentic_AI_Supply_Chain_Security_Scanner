# MCPScan Phase 16 — Release Candidate Sign-Off Report (`docs/RELEASE_SIGN_OFF.md`)

> [!CAUTION]
> **RELEASE RECOMMENDATION: HOLD / DO NOT LAUNCH TO PUBLIC YET.**  
> While all **local unit, integration, security-control, agent, alerting, gateway-boundary, and Playwright E2E checks** pass, **mandatory live-staging infrastructure gates** (immutable image deploy, managed PostgreSQL + TLS, live authenticated Redis, Postgres migration & `pg_dump`/`pg_restore` drill, live DNS/HTTPS/HSTS, GitHub Actions CI Trivy + SBOM run, multi-user staging load test, and independent penetration test) have **NOT** been executed in this local Windows environment.  
> **Dynamic execution (`MCPSCAN_ENABLE_DYNAMIC_WORKER_PLANE=false`) and the MCP Security Gateway (`MCPSCAN_ENABLE_SECURITY_GATEWAY=false`) remain disabled by default.**

---

## 1. Release Gate Matrix (All 20 Gates)

| # | Release Gate | Status | Evidence / Observed Result |
|---|---|---|---|
| 1 | Deploy immutable image to staging | **UNVERIFIED (NOT RUN)** | `Dockerfile` and `.github/workflows/ci.yml` exist; no Docker daemon or cloud staging cluster in this local session. |
| 2 | Managed PostgreSQL with TLS | **UNVERIFIED (NOT RUN)** | `MCPSCAN_DATABASE_URL` supports PostgreSQL + `psycopg`; not yet provisioned against managed Postgres with `sslmode=require`. |
| 3 | Authenticated Redis | **PARTIAL (Local Config PASS / Live Staging NOT RUN)** | `Settings` + `deploy/docker-compose.prod.yml` enforce `MCPSCAN_REDIS_URL` password (`tests/test_release_hardening.py`); live Redis 7 CI service configured in `.github/workflows/ci.yml`, tested locally with `fakeredis`. |
| 4 | Migrations verified against PostgreSQL | **PARTIAL (SQLite PASS / Live Postgres NOT RUN)** | Alembic `0001`–`0007` up/down verified on SQLite (`tests/test_tenant_auth_db.py`); live Postgres `alembic upgrade head` configured in `.github/workflows/ci.yml`. |
| 5 | Real backup & restore drill (`pg_dump` / `pg_restore`) | **UNVERIFIED (NOT RUN)** | Runbook documented in `DEPLOYMENT_RUNBOOK.md`; live drill not yet executed. |
| 6 | Live HTTPS, DNS, HSTS & `Secure` cookies | **UNVERIFIED (NOT RUN)** | `SecurityHeadersMiddleware` emits HSTS/CSP/XFO and `Settings.cookie_secure=True` is enforced in `production`; live domain/Caddy TLS not yet verified. |
| 7 | Trusted hosts & CORS | **PASS (Local)** | `TrustedHostMiddleware` & strict empty-by-default `CORSMiddleware` verified in `tests/test_load_and_ops.py`. |
| 8 | Registration, email verification, login, MFA, password reset | **PASS (Local)** | Argon2id, email token verification, TOTP MFA, password reset, and `SMTPEmailSender` / `HTTPTransactionalEmailSender` verified in `tests/test_tenant_auth_db.py` & `tests/test_release_hardening.py`. |
| 9 | Organization & tenant isolation | **PASS (Local)** | Cross-tenant `404` and zero data leakage verified across scans, inventory, alerts, gateways, and analytics (`test_tenant_auth_db.py`, `test_phase09_1_remediation.py`, `test_phase13_alerting_integrations.py`, `test_phase14_gateway.py`). |
| 10 | Agent enrollment, heartbeat, sync & revocation | **PASS (Local)** | Verified E2E in `tests/test_phase09_integration.py` and `tests/test_phase12_agent_lifecycle.py` (tombstones, unreadable distinction, SHA-256 drift, offline buffer, revocation stop, Windows DPAPI). |
| 11 | Alerts & notification delivery | **PASS (Local)** | Verified all 7 alert types, correlation, lifecycle history, encrypted secrets, mock HTTP Slack & HMAC-signed webhook receivers, `OutboxEmailSender`, and 3-attempt retry -> DLQ in `tests/test_phase13_alerting_integrations.py`. |
| 12 | Full Playwright E2E against staging | **PARTIAL (Local PASS / Staging NOT RUN)** | `cd web; npm run test:e2e` passed (`1 passed`) at `1440x900`, `1920x1080`, `1024x768`, and `390x844` against local `uvicorn`; not yet run against remote staging. |
| 13 | Container scanning & dependency auditing | **PARTIAL (`npm audit` WARN / CI Trivy NOT RUN)** | `npm audit --omit=dev` reported **2 moderate** advisories in `react-router-dom` (`6.28.0` -> upgrade to `7.18.7` is breaking); `pip-audit` + Trivy image/FS scans configured in `.github/workflows/ci.yml` (pending push). |
| 14 | Generate & archive SBOM | **UNVERIFIED (NOT RUN)** | CycloneDX SBOM generation (`sbom.cdx.json`, `python-sbom.cdx.json`) configured in `.github/workflows/ci.yml` (pending push). |
| 15 | Realistic multi-user load testing | **PARTIAL (Local Micro-Load PASS / Staging Load NOT RUN)** | `tests/test_load_and_ops.py` verified 20 concurrent requests (`p95 < 5000ms`); full multi-user staging load test not yet run. |
| 16 | Failure recovery (Redis, Postgres, workers) | **PARTIAL (Local PASS / Staging Failover NOT RUN)** | Worker orphan recovery, retries -> DLQ, notification DLQ, and offline agent/gateway buffering tested locally; live managed Postgres/Redis failover not yet drilled. |
| 17 | Logs, metrics, alerting & incident response | **PASS (Local)** | Structured JSON logging with secret redaction, `/readyz`, `/healthz`, `/metrics` Prometheus exposition, and alert/notification pipelines verified locally. |
| 18 | Independent penetration test | **UNVERIFIED (NOT RUN)** | Not yet commissioned/completed. |
| 19 | Privacy policy, terms, retention & data handling | **UNVERIFIED (Pending Legal Review)** | `LegalPage.tsx`, `SECURITY.md`, and 90-day retention defaults exist; formal legal/DPO sign-off pending. |
| 20 | Release sign-off report | **PASS (Created)** | This document (`docs/RELEASE_SIGN_OFF.md`). |

---

## 2. Summary Lists

- **Passed Gates (Local / Automated):** `7, 8, 9, 10, 11, 17, 20` (`ruff check`, `mypy --strict`, full `pytest` suite, and Playwright E2E all green locally).
- **Failed / Advisory Gates:** None failing automated tests; `npm audit --omit=dev` flagged **2 moderate** advisories in `react-router-dom` (`6.28.0` — tracked for upgrade to v7 or mitigation).
- **Unverified / Staging-Pending Gates:** `1, 2, 3 (live), 4 (live Postgres), 5, 6, 12 (remote staging), 13 (Trivy/pip-audit CI), 14, 15 (staging load), 16 (live failover), 18, 19`.
- **Feature Gates Kept Disabled by Default:**
  - `MCPSCAN_ENABLE_DYNAMIC_WORKER_PLANE=false` (dynamic sandbox execution off until isolated microVM + pen-test sign-off).
  - `MCPSCAN_ENABLE_SECURITY_GATEWAY=false` (returns `503` on gateway enrollment/policy creation until general-customer beta sign-off).

## 3. Known Limitations
1. All automated tests ran on Windows (`win32`) against SQLite + `fakeredis` + local HTTP/stdio fixtures; remote Linux/PostgreSQL/Redis behavior is pending the `.github/workflows/ci.yml` runner and staging deploy.
2. `react-router-dom@6.28.0` has 2 moderate upstream advisories (`GHSA-wrjc-x8rr-h8h6`, `GHSA-337j-9hxr-rhxg`) requiring a major v7 upgrade or router review before GA.
3. Static capability-graph analysis infers potential paths and does not prove runtime exploitability.

## 4. Rollback Instructions
1. **Application Rollback:** Redeploy the previous immutable image digest in `deploy/k8s/mcpscan-prod.yaml` (`kubectl rollout undo deployment/mcpscan-api -n mcpscan && kubectl rollout undo deployment/mcpscan-worker -n mcpscan`) or revert the Docker Compose image tag.
2. **Feature Kill-Switches (Zero-Downtime):** Set `MCPSCAN_ENABLE_SECURITY_GATEWAY=false`, `MCPSCAN_ENABLE_DYNAMIC_WORKER_PLANE=false`, and `MCPSCAN_NOTIFICATIONS_ENABLED=false` (or org preference toggle) and restart API/worker pods.
3. **Database Rollback:** Restore from the pre-deploy `pg_dump` snapshot taken before `alembic upgrade head`, or run `alembic downgrade <previous_revision>` if no destructive data backfill occurred.

## 5. Release Owner Approvals (Required Before Public Beta)

| Role | Owner | Status | Date |
|---|---|---|---|
| **Engineering / Platform Lead** | _TBD_ | Pending Staging & CI Green | — |
| **Security Lead / AppSec** | _TBD_ | Pending Trivy/SBOM & Pen-Test | — |
| **Operations / SRE** | _TBD_ | Pending Postgres Backup & Failover Drill | — |
| **Legal / Privacy** | _TBD_ | Pending `LegalPage.tsx` & Retention Review | — |
