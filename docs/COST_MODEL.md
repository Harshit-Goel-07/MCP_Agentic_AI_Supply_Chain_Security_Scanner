# MCPScan SaaS Cost & Capacity Model

## 1. Per-Scan Resource Profile (Static-Only Public SaaS)
- **Deterministic + Graph Scan:** ~5–25 ms CPU time, ~0 external API calls (`$0.00` LLM cost).
- **Local TF-IDF Semantic Scan (optional):** ~20–60 ms CPU time, `$0.00` external API cost.
- **Database Footprint:** ~4–15 KB per `ScanJob` + `FindingRecord`s + `ReportRecord`.

## 2. Baseline Production Sizing (10,000 Scans / Day)
- **Peak Concurrency Assumption:** ~1–5 concurrent scans/sec (bursts up to 20 req/sec).
- **Compute:** 2x API replicas (0.5 vCPU, 512 MiB RAM each) + 2x Worker replicas (0.5 vCPU, 512 MiB RAM each).
- **Managed PostgreSQL:** 2 vCPU, 4 GiB RAM, 50 GiB SSD (~90-day retention).
- **Managed Redis:** 1 GiB RAM (rate limiting + job queue + concurrency slots).
- **Estimated Monthly Infrastructure Cost:** ~\$60–\$120/month on standard cloud PaaS/Kubernetes tiers, or **< \$0.0005 per scan** at 10,000 scans/day.
