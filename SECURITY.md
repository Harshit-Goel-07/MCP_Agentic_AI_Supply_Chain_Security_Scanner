# Security Policy & Vulnerability Disclosure

## Reporting a Vulnerability
If you discover a security issue in MCPScan (such as tenant isolation bypass, authentication/CSRF flaw, command execution on the public API, or report XSS/formula injection), please report it privately rather than opening a public issue:
- **Contact:** Security Team (`security@mcpscan.local` — replace with your organization's security alias before public launch)
- **Expected Response:** Acknowledgment within 48 hours and coordinated disclosure timeline.

## Security Architecture Commitments
- **Static-Only Public API:** Public API and async worker endpoints reject `command`, `args`, and `env` (`422`) and enforce `allow_live_enumeration=False`.
- **Default-Off Dynamic Execution:** `MCPSCAN_ENABLE_DYNAMIC_WORKER_PLANE` is `false` by default and must not be enabled in multi-tenant production without microVM isolation and an independent penetration test.
- **Minimal Data & Privacy:** Only account email is stored as PII; API keys, session tokens, and email tokens are stored as SHA-256 hashes only; passwords use Argon2id (`pwdlib`).
