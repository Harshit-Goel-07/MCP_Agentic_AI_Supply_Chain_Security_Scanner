# MCPScan SaaS Release Evidence & Gate Sign-Off (`docs/RELEASE_EVIDENCE.md`)

> [!WARNING]
> **Release Status: LOCAL VERIFIED — PENDING GITHUB ACTIONS CI RUN & LIVE STAGING DRILL.**  
> All local quality, security, frontend build, Playwright E2E, production Redis-auth validation, and SMTP/HTTP email delivery tests passed in this environment. The remote GitHub Actions CI run (`.github/workflows/ci.yml` covering Python 3.11/3.12, live Postgres 16 + authenticated Redis 7 services, Linux/Windows frontend builds, `pip-audit`, Trivy container scan, and CycloneDX SBOM) is **NOT YET RUN** until pushed to `origin`.

## 1. Build & Artifact Provenance
- **Base Git Commit:** `5caa84b` (plus Phase 01–11 working-tree changes)
- **Local Verification Environment:** Windows (`win32`), Python `3.12.1`, Node.js `v22.19.0`
- **`requirements.lock` SHA-256:** `46445317D74F5EDF019F5FC019F4F02B5ED87D2568EA99E29A115B2435B5C07C`
- **`web/dist/index.html` SHA-256:** `6830C1DC9B379224F5565A18F71B9B2F7CFAE2F5EF80BD982E5C6F301A67C400`

## 2. Release Gate Matrix

| Gate | Status | Evidence / Exact Command & Observed Result |
|---|---|---|
| **Full Backend Test Suite** | **PASS (Local)** | `.\.venv\Scripts\pytest.exe -q --cov=mcpscan --cov-report=term-missing` -> **85 passed, 0 failed**, **80%** total coverage. |
| **Type Safety (`mypy --strict`)** | **PASS (Local)** | `.\.venv\Scripts\mypy.exe mcpscan` -> **Success: no issues found in 72 source files**. |
| **Linting & Security (`ruff`)** | **PASS (Local)** | `.\.venv\Scripts\ruff.exe check mcpscan tests` and `ruff check --select S mcpscan/api mcpscan/auth mcpscan/db mcpscan/worker.py mcpscan/scanner.py` -> **All checks passed**. |
| **Clean Frontend Build (`web/`)** | **PASS (Local)** | `cd web; npm ci && npm run build` (`tsc -b && vite build`) -> **0 errors**, built `web/dist` in `10.62s`. |
| **Playwright Browser E2E** | **PASS (Local)** | `cd web; npm run test:e2e` -> **1 passed (11.5s)** using portable Python resolver (`web/playwright.config.ts`) and `testInfo.outputPath()` artifacts (`web/tests/e2e.spec.ts`). |
| **Production Redis Auth & Fail-Fast Config** | **PASS (Local)** | `tests/test_release_hardening.py`: `Settings` rejects missing/unauthenticated `MCPSCAN_REDIS_URL` in production or `require_redis_auth=True`; `deploy/docker-compose.prod.yml` enforces `redis://:${REDIS_PASSWORD:?Set REDIS_PASSWORD}@redis:6379/0`. |
| **Production Email Delivery (`SMTP` / `HTTP`)** | **PASS (Local)** | `tests/test_release_hardening.py`: `SMTPEmailSender` (STARTTLS + login + token), `HTTPTransactionalEmailSender` (Bearer JSON relay), and fail-fast rejection of `NullEmailSender` in `production`. |
| **API Hardening, Tenant Auth, Worker, Inventory & Alerts** | **PASS (Local)** | Covered in `test_api_security.py`, `test_tenant_auth_db.py` (Alembic `0001`–`0005`), `test_async_jobs_and_reports.py`, `test_phase09_1_remediation.py`, `test_phase09_integration.py`, `test_dynamic_isolation.py`, `test_load_and_ops.py`. |
| **GitHub Actions CI (`ubuntu-latest` + `windows-latest`)** | **NOT RUN (Pending Push)** | Configured in `.github/workflows/ci.yml`: Python `3.11` & `3.12`, Postgres 16 + Redis 7 (`--requirepass`) services, `alembic upgrade head`, Linux & Windows `npm ci && npm run build`, Playwright E2E, `pip-audit`, Trivy FS/image scan, and CycloneDX SBOM (`sbom.cdx.json`). |
| **Live Staging Postgres/Redis & Backup Drill** | **NOT RUN** | Documented in `DEPLOYMENT_RUNBOOK.md`; pending managed PostgreSQL + Redis staging drill. |
| **Live DNS, TLS/HTTPS & Pen-Test** | **NOT RUN** | `deploy/Caddyfile` & `deploy/k8s/mcpscan-prod.yaml` ready; pending staging domain, TLS check, and independent penetration test. |

## 3. Unresolved Pre-Launch Actions
1. **Run GitHub Actions CI to Green:** Commit and push changes to GitHub so `.github/workflows/ci.yml` executes on clean `ubuntu-latest` and `windows-latest` runners, and record the passing workflow run URL/ID here.
2. **Staging Verification:** Run `alembic upgrade head`, `pg_dump` / `pg_restore`, authenticated Redis connectivity, and Caddy HTTPS verification in staging.
3. **Dynamic Execution Remains Off:** Keep `MCPSCAN_ENABLE_DYNAMIC_WORKER_PLANE=false` until microVM isolation + independent pen-test are signed off.
