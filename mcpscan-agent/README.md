# MCPScan Agent (`mcpscan-agent`)

Least-privilege local discovery and inventory agent for **MCPScan SaaS** (Windows, macOS, and Linux).

## Security & Least-Privilege Guarantees
- Runs as your normal user account — **never** requires Administrator / `root` privileges.
- Reads client configs (`Claude Desktop`, `Cursor`, `VS Code`, `Windsurf`) **read-only** and never modifies them.
- Only inspects servers you **explicitly approve** via `mcpscan-agent approve --server <name>`.
- Binds every approved server to an **immutable SHA-256 fingerprint** covering resolved executable path, executable binary/script SHA-256, arguments, transport, endpoint URL, and allowed env var keys. Any change triggers `ApprovalDriftError` until re-approved.
- **Never uploads** `env` variables, API tokens, raw command arguments, or unrelated local files.
- Authenticates via a **short-lived enrollment token** exchanged for a **rotating agent credential** stored in the OS credential vault.

## Installation & OS Setup

```bash
cd mcpscan-agent
python -m pip install -e .
```

### Windows
- Uses **Windows DPAPI** (`CryptProtectData` / `CryptUnprotectData`) bound to your Windows user profile, with user-only ACLs (`icacls`) applied to `credential.dpapi`, `config.json`, `agent_state.json`, and `offline_buffer.json`.
- No extra system packages required.

### macOS
- Uses **macOS Keychain** via `/usr/bin/security`.
- No extra system packages required on standard macOS desktop installations.

### Linux
- Uses **Freedesktop Secret Service** (`secret-tool` / `libsecret` + GNOME Keyring or KWallet). Install `libsecret-tools` (Debian/Ubuntu) or `libsecret` (RHEL/Fedora) if `secret-tool` is missing:
  ```bash
  sudo apt-get install -y libsecret-tools
  ```
- **Fail-closed in production:** If `MCPSCAN_AGENT_PRODUCTION=1` is set or `--allow-insecure-file-cred-store` is not explicitly passed, enrollment fails closed when Secret Service is unavailable.
- For headless non-production Linux CI/containers only, you may explicitly opt in to `0600` file storage:
  ```bash
  mcpscan-agent enroll --api-url https://mcpscan.example --token <TOKEN> --allow-insecure-file-cred-store
  ```

## Usage

### 1. Discover & Explicitly Approve Servers
```bash
mcpscan-agent discover
# If multiple configs define the same server name, disambiguate explicitly:
mcpscan-agent approve --server <server-name> --client cursor --source ~/.cursor/mcp.json
# Or select by index from the matching table:
mcpscan-agent approve --server <server-name> --index 2
```

### 2. Enroll, Sync & Run Background Service
```bash
mcpscan-agent enroll --api-url https://mcpscan.example --token <ENROLLMENT_TOKEN> --name my-workstation
mcpscan-agent sync --scan
mcpscan-agent run --interval 60 --scan
```

### 3. Health & Diagnostics
```bash
mcpscan-agent status
mcpscan-agent health --json
mcpscan-agent doctor
```

## Server Lifecycle, Disappearance & Retention Policy
- **Disappearance vs. Unreadable Configs:** When an approved server's config file is missing or the server entry is removed from valid JSON, the agent sends an explicit **removal tombstone** (`lifecycle_state="removed"`). When a config file is temporarily locked, unreadable, or half-written invalid JSON, the agent reports `lifecycle_state="unreadable"` and preserves existing tools instead of falsely removing them.
- **Retention:** Tombstoned (`removed`) and `stale` servers retain their historical tool versions, scan reports, and findings for auditability according to the organization's retention policy (default `90` days). If a removed server is later restored in local configuration, it transitions back to active tracking on the next sync.
- **Revocation:** If the SaaS platform revokes an agent (`401`/`403`), the agent clears its local credential, persists `revoked=true`, stops the background service immediately, and refuses all future syncs until re-enrolled.
- **Offline Buffer:** Unsent submissions are stored in `offline_buffer.json` with a SHA-256 integrity envelope, `0600`/user-ACL permissions, 7-day retention, 50-entry / 1 MiB bounds, and automatic quarantine (`offline_buffer.corrupt.<ts>.json`) on corruption.
