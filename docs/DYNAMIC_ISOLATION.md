# Optional Dynamic Execution Worker Plane (Phase 07)

> [!CAUTION]
> **Disabled by Default:** `MCPSCAN_ENABLE_DYNAMIC_WORKER_PLANE` defaults to `false`. Public SaaS deployments MUST keep this disabled until microVM-level isolation (e.g., Firecracker / Kata Containers / gVisor) and an independent penetration test are completed and signed off.

## 1. Why Dynamic Execution Is Isolated & Default-Off
Running third-party MCP server commands (`npx`, `python`, `sh`) executes arbitrary untrusted code. The public API and standard static worker (`mcpscan.worker`) **never** execute submitted commands.

## 2. Architecture & Security Controls (`mcpscan/dynamic/isolated_plane.py`)
1. **Separate Worker Plane:** Never runs on the API host or shares API/DB/Redis credentials.
2. **Fail-Closed Authorization (`validate_dynamic_authorization`):**
   - Requires `MCPSCAN_ENABLE_DYNAMIC_WORKER_PLANE=true`.
   - Requires `owner_verified=True` and `human_reviewed=True` in `DynamicExecutionPolicy`.
   - Enforces an explicit command allowlist (`allowed_commands`).
3. **Disposable Container / MicroVM Spec (`build_disposable_container_args`):**
   - `--rm --init`, `--read-only`, `--tmpfs /tmp:rw,noexec,nosuid,size=64m`
   - `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--user=65534:65534`
   - `--cpus=0.5`, `--memory=256m`, `--pids-limit=64`
   - `--network=none` by default (or dedicated egress-filtering proxy for allowlisted destinations)
   - Zero host mounts, zero host sockets (`/var/run/docker.sock` never mounted), zero ambient cloud/DB env vars.
4. **Guaranteed Teardown & Redaction:**
   - `disposable_workspace()` deletes ephemeral directories on normal exit, crash, or timeout.
   - `redact_value()` scrubs any accidental secret patterns from captured stdout/stderr, and every execution emits an audit log event.

## 3. Production Enablement Gate
Before enabling in any multi-tenant environment:
1. Deploy on a Linux host with Firecracker/Kata/gVisor runtimeClass (not plain Windows/Docker subprocesses).
2. Enforce DNS & egress firewall rules blocking RFC1918, loopback, and cloud metadata (`169.254.169.254`).
3. Complete an independent penetration test verifying container/microVM escape and cross-tenant containment.
