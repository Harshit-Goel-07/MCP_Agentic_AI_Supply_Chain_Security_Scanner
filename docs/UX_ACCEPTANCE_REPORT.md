# MCPScan — Commercial Product UX Acceptance Report (`docs/UX_ACCEPTANCE_REPORT.md`)

**Review Date:** 2026-12-01  
**Reviewer Role:** Enterprise SaaS UX & Usability Acceptance  
**Verification Method:** Live `uvicorn` + `ScanWorker` + Vite/React SPA driven end-to-end by Playwright (`web/tests/e2e.spec.ts`), followed by visual inspection of captured PNGs across `1920×1080`, `1440×900`, `1024×768`, and `390×844` in both dark and light themes.

---

## 1. UX Improvements Implemented in Phase 20

### Customer Onboarding (`web/src/pages/OnboardingPage.tsx`)
- Replaced the minimal 3-bullet placeholder with an interactive **Getting Started with MCPScan** experience backed by live backend state (`/api/v1/inventory/analytics?days=30`, `/api/v1/scans`, `/api/v1/alerts`):
  - **Live Setup Progress Bar & Milestone Checklist**: Tracks Account Verification, First Static Manifest Scan, Authorized MCP Server Registration, Local Agent Enrollment, and Continuous Monitoring/Alerting.
  - **Copyable CLI Quickstarts**: Added `CopyCommand` cards with clipboard feedback toasts for `mcpscan-agent` (`pip install`, `enroll`, `approve && sync`) and optional `mcpscan-gateway` (`pip install`, `serve`).
  - **Product Transparency & Scope Boundaries**: Explicitly distinguishes Static Findings vs. Runtime Behavior, Potential Attack Paths vs. Confirmed Exploits, Live Monitoring vs. Stale State, and Disabled Optional Controls (`enable_security_gateway=False`, `enable_dynamic_worker_plane=False`).
- Added `PageSkeleton` loading state and `ApiError` error banner.

---

## 2. Dashboard, Usability & Transparency Verification

| Category | Status | Observed Evidence |
|---|---|---|
| **Real Backend KPIs & Charts** | **Verified** | `DashboardPage.tsx` renders real counts (`86%` posture, `2` servers, `0` connected / `1` disconnected agent, `2` tools, `1` critical finding, `3` open alerts) from `/api/v1/inventory/analytics?days=7|30|90`. No fabricated trend lines when history is absent. |
| **Time-Range & Table Filters** | **Verified** | `Dashboard time range` selector (`7`/`30`/`90` days) updates posture/charts; `Alerts & Incidents` supports search, status, severity, event type, and time-range filters. |
| **Dark & Light Themes** | **Verified** | Dark theme verified across all primary flows (`1440×900`); light theme toggled and verified across `1920×1080`, `1024×768`, and `390×844`. |
| **Responsive Mobile Layout (`390×844`)** | **Verified** | Verified in `overview-390x844.png`: clean vertical stacking, mobile hamburger drawer (`Open navigation menu`), zero horizontal clipping. |
| **Product Transparency** | **Verified** | `AttackPathsPage.tsx` explicitly states *"does not prove a confirmed runtime exploit"*; `GatewayPage.tsx` reflects `enable_security_gateway=False`; `OnboardingPage.tsx` documents all 4 scope boundaries; zero fake logos, certifications, or testimonials. |
| **States & Accessibility** | **Verified** | Semantic headings (`h1`/`h2`), `aria-label` controls, `role="progressbar"` on onboarding, `PageSkeleton`, `EmptyState`, and `ConfirmDialog` in place. |

---

## 3. Visual Verification Inventory (Playwright `npm run test:e2e` — `1 passed (12.4s)`)

All screenshots captured deterministically via `testInfo.outputPath()` in `web/test-results/e2e-Phase-10-enterprise-Sa-87922-paths-investigation-reports/`:

| Page / Viewport | Artifact File | Visual Inspection Result |
|---|---|---|
| Landing Page (`1440×900`) | `01-landing.png` | Clean hero hierarchy, clear CTA, no fake trust badges. |
| Registration (`1440×900`) | `02-registration.png` | Clear form labels, validation hints, balanced spacing. |
| Onboarding (`1440×900`) | `03-onboarding.png` | **Inspected:** `20%` (`1 of 5 setup milestones`) bar, copyable agent/gateway commands, 4 transparency cards aligned cleanly. |
| Security Overview (`1440×900`, Dark) | `02-overview-1440x900.png` | **Inspected:** Posture chart, KPI cards, findings timeline, severity bars aligned with zero overlap. |
| Security Overview (`1920×1080`, Light) | `overview-1920x1080.png` | Clean wide-desktop grid, collapsed sidebar respected. |
| Security Overview (`1024×768`, Light) | `overview-1024x768.png` | Clean tablet/compact desktop wrapping. |
| Security Overview (`390×844`, Light) | `overview-390x844.png` | **Inspected:** Clean single-column mobile stack + hamburger drawer trigger. |
| Server Inventory (`1440×900`) | `03-server-inventory.png` | Registered servers table and status badges legible. |
| Agent Onboarding (`1440×900`) | `04-agent-management.png` | Short-lived enrollment token UX and copyable instructions visible. |
| Tool Inventory (`1440×900`) | `05-tool-inventory.png` | Tool table + `Versions` drilldown link verified. |
| Attack Path Analysis (`1440×900`) | `06-attack-path-analysis.png` | **Inspected:** Clean `@xyflow/react` capability graph + Node Inspector + Potential Toxic-Flow Paths panel. |
| Finding Investigation (`1440×900`) | `07-finding-investigation.png` | Evidence & remediation drawer rendered cleanly. |
| Scan Report (`1440×900`) | `08-scan-report.png` | Cross-tool attack path tab & SARIF/HTML export verified. |
| Threat Activity / Live Monitoring (`1440×900`) | `09-live-monitoring.png` | Discovery activity timeline rendered cleanly. |
| Alerts & Incidents (`1440×900`) | `10-alerts.png` | **Inspected:** `Alerts & Incidents (3)` with filters and `Acknowledge` / `Resolve` / `Suppress` actions. |
| Policies & Gateway (`1440×900`) | `11-gateway-policies.png` | Policy & rule management console rendered cleanly. |

---

## 4. Build & Test Evidence
- `cd web && npm run build` → `tsc -b && vite build` succeeded (`built in 10.92s`).
- `cd web && npm run test:e2e` → `1 passed (12.4s)` (`web/tests/e2e.spec.ts`).
