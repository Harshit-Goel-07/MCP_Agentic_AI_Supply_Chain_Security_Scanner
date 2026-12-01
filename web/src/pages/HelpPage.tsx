export function HelpPage() {
  return (
    <div className="card">
      <h1>MCPScan Help &amp; CI/CD Integration</h1>
      <h2>Static-Only Security Guarantee</h2>
      <p className="muted">
        The public SaaS scanner never executes MCP server commands, scripts, or environment
        variables. To scan live stdio servers, run the <code>mcpscan</code> CLI in your own
        trusted environment.
      </p>
      <h2>CI/CD Integration</h2>
      <pre className="card" style={{ overflowX: "auto" }}>
        {`curl -sS -X POST https://your-mcpscan-host/api/v1/scans/sarif \\
  -H "X-API-Key: $MCPSCAN_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d @manifest.json -o mcpscan.sarif`}
      </pre>
    </div>
  );
}
