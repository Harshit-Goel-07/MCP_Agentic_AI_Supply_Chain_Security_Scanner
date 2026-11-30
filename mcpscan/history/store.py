"""SQLite-backed scan history store.

Zero-config persistence: stores scan results, findings summaries, and risk scores in a local
SQLite database so users can track their security posture over time without any external
database. Supports automatic drift detection by comparing against the previous scan.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcpscan.models import ScanResult


_DEFAULT_DB = Path.home() / ".mcpscan" / "history.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     TEXT UNIQUE NOT NULL,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    mode        TEXT NOT NULL DEFAULT 'static',
    risk_score  INTEGER NOT NULL DEFAULT 0,
    servers     TEXT NOT NULL DEFAULT '[]',
    finding_count INTEGER NOT NULL DEFAULT 0,
    chain_count INTEGER NOT NULL DEFAULT 0,
    findings_hash TEXT NOT NULL DEFAULT '',
    severity_counts TEXT NOT NULL DEFAULT '{}',
    scanner_version TEXT NOT NULL DEFAULT '',
    raw_json    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id     TEXT NOT NULL,
    rule_id     TEXT NOT NULL,
    severity    TEXT NOT NULL,
    tool        TEXT,
    server      TEXT,
    title       TEXT NOT NULL,
    confidence  REAL NOT NULL DEFAULT 1.0,
    owasp_mcp_id TEXT,
    FOREIGN KEY (scan_id) REFERENCES scans(scan_id)
);

CREATE INDEX IF NOT EXISTS idx_scans_started ON scans(started_at);
CREATE INDEX IF NOT EXISTS idx_scans_servers ON scans(servers);
CREATE INDEX IF NOT EXISTS idx_findings_rule ON findings_log(rule_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings_log(scan_id);
"""


@dataclass
class ScanSummary:
    """Lightweight summary of a stored scan for listing."""

    scan_id: str
    started_at: str
    mode: str
    risk_score: int
    finding_count: int
    chain_count: int
    servers: list[str]
    severity_counts: dict[str, int]
    findings_hash: str
    scanner_version: str


class ScanStore:
    """Persistent scan history backed by SQLite."""

    def __init__(self, db_path: Path | None = None) -> None:
        self._db_path = db_path or _DEFAULT_DB
        if str(self._db_path) != ":memory:":
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._db_path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)

    def __enter__(self) -> ScanStore:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def save(self, result: ScanResult) -> str:
        """Persist a scan result and return the scan_id."""
        import hashlib
        import uuid

        scan_id = hashlib.sha256(
            f"{result.started_at.isoformat()}-{uuid.uuid4().hex[:8]}-{result.findings_hash()}".encode()
        ).hexdigest()[:16]

        server_names = [s.name for s in result.servers]
        raw_json = result.model_dump_json()

        self._conn.execute(
            """
            INSERT OR REPLACE INTO scans
            (scan_id, started_at, finished_at, mode, risk_score, servers,
             finding_count, chain_count, findings_hash, severity_counts,
             scanner_version, raw_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                result.started_at.isoformat(),
                result.finished_at.isoformat() if result.finished_at else None,
                result.mode,
                result.risk_score,
                json.dumps(server_names),
                len(result.findings),
                len(result.chains),
                result.findings_hash(),
                json.dumps(result.severity_counts()),
                result.scanner_version,
                raw_json,
            ),
        )

        # Log individual findings for querying
        for finding in result.findings:
            self._conn.execute(
                """
                INSERT INTO findings_log
                (scan_id, rule_id, severity, tool, server, title, confidence, owasp_mcp_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    scan_id,
                    finding.rule_id,
                    finding.severity.value,
                    finding.tool,
                    finding.server,
                    finding.title,
                    finding.confidence,
                    finding.owasp_mcp_id,
                ),
            )

        self._conn.commit()
        return scan_id

    def list_scans(self, limit: int = 20) -> list[ScanSummary]:
        """List recent scans, most recent first."""
        rows = self._conn.execute(
            "SELECT * FROM scans ORDER BY started_at DESC LIMIT ?", (limit,)
        ).fetchall()
        return [self._row_to_summary(row) for row in rows]

    def get_scan(self, scan_id: str) -> ScanResult | None:
        """Retrieve a full scan result by ID."""
        row = self._conn.execute(
            "SELECT raw_json FROM scans WHERE scan_id = ?", (scan_id,)
        ).fetchone()
        if row is None:
            return None
        return ScanResult.model_validate_json(row["raw_json"])

    def get_latest_for_servers(self, server_names: list[str]) -> ScanResult | None:
        """Get the most recent scan that covers any of the given servers."""
        for name in server_names:
            row = self._conn.execute(
                "SELECT raw_json FROM scans WHERE servers LIKE ? ORDER BY started_at DESC LIMIT 1",
                (f"%{name}%",),
            ).fetchone()
            if row:
                return ScanResult.model_validate_json(row["raw_json"])
        return None

    def detect_drift(self, result: ScanResult) -> list[Finding]:
        """Compare result against the most recent scan for these servers to detect tool drift."""
        from mcpscan.scanner import diff_scans

        server_names = [s.name for s in result.servers]
        previous = self.get_latest_for_servers(server_names)
        if previous is None:
            return []
        return diff_scans(previous, result)

    def get_finding_trends(self, limit: int = 10) -> list[dict[str, Any]]:
        """Get risk score trends over recent scans."""
        rows = self._conn.execute(
            "SELECT scan_id, started_at, risk_score, finding_count, severity_counts "
            "FROM scans ORDER BY started_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
        return [
            {
                "scan_id": row["scan_id"],
                "started_at": row["started_at"],
                "risk_score": row["risk_score"],
                "finding_count": row["finding_count"],
                "severity_counts": json.loads(row["severity_counts"]),
            }
            for row in rows
        ]

    def get_top_rules(self, limit: int = 10) -> list[dict[str, Any]]:
        """Get the most frequently triggered rules across all scans."""
        rows = self._conn.execute(
            """
            SELECT rule_id, severity, COUNT(*) as count, AVG(confidence) as avg_confidence
            FROM findings_log
            GROUP BY rule_id
            ORDER BY count DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [
            {
                "rule_id": row["rule_id"],
                "severity": row["severity"],
                "count": row["count"],
                "avg_confidence": round(row["avg_confidence"], 3),
            }
            for row in rows
        ]

    def close(self) -> None:
        """Close the database connection."""
        self._conn.close()

    @staticmethod
    def _row_to_summary(row: sqlite3.Row) -> ScanSummary:
        return ScanSummary(
            scan_id=row["scan_id"],
            started_at=row["started_at"],
            mode=row["mode"],
            risk_score=row["risk_score"],
            finding_count=row["finding_count"],
            chain_count=row["chain_count"],
            servers=json.loads(row["servers"]),
            severity_counts=json.loads(row["severity_counts"]),
            findings_hash=row["findings_hash"],
            scanner_version=row["scanner_version"],
        )
