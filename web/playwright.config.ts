import fs from "node:fs";
import path from "node:path";
import { defineConfig } from "@playwright/test";

function resolvePythonExecutable(): string {
  if (process.env.MCPSCAN_PYTHON) {
    return process.env.MCPSCAN_PYTHON;
  }
  const candidates =
    process.platform === "win32"
      ? [path.resolve("..", ".venv", "Scripts", "python.exe"), "python"]
      : [path.resolve("..", ".venv", "bin", "python"), "python3", "python"];
  for (const candidate of candidates) {
    if (!candidate.includes(path.sep) || fs.existsSync(candidate)) {
      return candidate;
    }
  }
  return process.platform === "win32" ? "python" : "python3";
}

export default defineConfig({
  testDir: "./tests",
  timeout: 30_000,
  use: {
    baseURL: "http://127.0.0.1:8099",
    headless: true
  },
  webServer: {
    command: `"${resolvePythonExecutable()}" tests/e2e_server.py`,
    url: "http://127.0.0.1:8099/healthz",
    reuseExistingServer: false,
    timeout: 20_000
  }
});
