"""Scan history: SQLite-based persistence for tracking scans over time.

Enables:
- Automatic drift detection against the last scan of each server.
- Historical risk score tracking.
- CLI `mcpscan history` command for reviewing past scans.
"""

from mcpscan.history.store import ScanStore

__all__ = ["ScanStore"]
