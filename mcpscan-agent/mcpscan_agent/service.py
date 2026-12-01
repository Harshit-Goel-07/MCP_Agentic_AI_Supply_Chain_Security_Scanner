"""Opt-in continuous background agent service with integrity-checked offline buffer, tombstones, and recovery."""

from __future__ import annotations

import hashlib
import json
import logging
import signal
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from mcpscan_agent.client import AgentApiClient
from mcpscan_agent.config import (
    AgentConfig,
    clear_credential_for_config,
    default_config_dir,
    get_credential_for_config,
    save_config,
)
from mcpscan_agent.discovery import (
    ApprovalDriftError,
    build_sanitized_submission,
    build_tombstone_submission,
    build_unreadable_submission,
    enumerate_local_server,
    inspect_approved_server_presence,
)
from mcpscan_agent.secrets import restrict_file_permissions

_logger = logging.getLogger("mcpscan_agent.service")

MAX_BUFFER_ITEMS = 50
MAX_BUFFER_BYTES = 1_048_576
MAX_BUFFER_AGE_SECONDS = 7 * 86_400


def _buffer_path(base_dir: Path | None = None) -> Path:
    return (base_dir or default_config_dir()) / "offline_buffer.json"


def _state_path(base_dir: Path | None = None) -> Path:
    return (base_dir or default_config_dir()) / "agent_state.json"


def _entries_checksum(entries: list[dict[str, Any]]) -> str:
    canonical = json.dumps(entries, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _prune_entries(entries: list[dict[str, Any]], now_ts: float | None = None) -> list[dict[str, Any]]:
    now = now_ts if now_ts is not None else time.time()
    fresh = [
        e
        for e in entries
        if isinstance(e, dict)
        and isinstance(e.get("servers"), list)
        and (now - float(e.get("created_at", now))) <= MAX_BUFFER_AGE_SECONDS
    ]
    bounded = fresh[-MAX_BUFFER_ITEMS:]
    while len(bounded) > 1:
        encoded = json.dumps(
            {"version": 1, "entries": bounded, "sha256": _entries_checksum(bounded)}
        ).encode("utf-8")
        if len(encoded) <= MAX_BUFFER_BYTES:
            break
        bounded.pop(0)
    return bounded


def _write_buffer(path: Path, entries: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    bounded = _prune_entries(entries)
    if not bounded:
        path.unlink(missing_ok=True)
        return
    envelope = {
        "version": 1,
        "entries": bounded,
        "sha256": _entries_checksum(bounded),
    }
    path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    restrict_file_permissions(path)


def load_offline_buffer(base_dir: Path | None = None) -> tuple[list[dict[str, Any]], str]:
    """Load and verify offline buffer integrity; quarantine corrupt files."""
    p = _buffer_path(base_dir)
    if not p.is_file():
        return [], "empty"
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if (
            not isinstance(raw, dict)
            or raw.get("version") != 1
            or not isinstance(raw.get("entries"), list)
            or not isinstance(raw.get("sha256"), str)
        ):
            raise ValueError("invalid_envelope")
        entries = raw["entries"]
        if _entries_checksum(entries) != raw["sha256"]:
            raise ValueError("checksum_mismatch")
        return _prune_entries(entries), "ok"
    except Exception:
        quarantine = p.with_name(f"offline_buffer.corrupt.{int(time.time())}.json")
        try:
            p.replace(quarantine)
            restrict_file_permissions(quarantine)
        except OSError:
            p.unlink(missing_ok=True)
        return [], "corrupt_quarantined"


def append_offline_buffer(payload: list[dict[str, Any]], *, trigger_scan: bool, base_dir: Path | None = None) -> None:
    p = _buffer_path(base_dir)
    existing, _ = load_offline_buffer(base_dir)
    existing.append(
        {
            "created_at": time.time(),
            "trigger_scan": trigger_scan,
            "servers": payload,
        }
    )
    _write_buffer(p, existing)


def flush_offline_buffer(client: AgentApiClient, *, base_dir: Path | None = None) -> int:
    p = _buffer_path(base_dir)
    items, status = load_offline_buffer(base_dir)
    if status != "ok" or not items:
        return 0
    flushed = 0
    remaining: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        try:
            client.submit_inventory(item["servers"], trigger_scan=bool(item.get("trigger_scan", False)))
            flushed += 1
        except httpx.HTTPError:
            remaining = items[idx:]
            break
    _write_buffer(p, remaining)
    return flushed


def load_agent_state(base_dir: Path | None = None) -> dict[str, Any]:
    p = _state_path(base_dir)
    if not p.is_file():
        return {}
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _write_agent_state(base_dir: Path | None, state: dict[str, Any]) -> None:
    p = _state_path(base_dir)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(state, indent=2), encoding="utf-8")
    restrict_file_permissions(p)


class AgentBackgroundService:
    """Continuous least-privilege agent loop inspecting only approved servers."""

    def __init__(
        self,
        cfg: AgentConfig,
        *,
        cfg_path: Path | None = None,
        interval_seconds: float = 60.0,
        trigger_scan: bool = False,
        max_backoff_seconds: float = 300.0,
    ) -> None:
        self.cfg = cfg
        self.cfg_path = cfg_path
        self.interval_seconds = interval_seconds
        self.trigger_scan = trigger_scan
        self.max_backoff_seconds = max_backoff_seconds
        self.stop_event = threading.Event()
        self.revoked = cfg.revoked
        self.consecutive_failures = 0
        self.last_error: str | None = None
        self._backoff = 2.0

    def _record_state(self, status: str, base_dir: Path | None) -> None:
        buf_items, buf_status = load_offline_buffer(base_dir)
        _write_agent_state(
            base_dir,
            {
                "last_sync_at": datetime.now(UTC).isoformat(),
                "last_status": status,
                "consecutive_failures": self.consecutive_failures,
                "last_error": self.last_error,
                "revoked": self.revoked,
                "offline_buffer_count": len(buf_items),
                "offline_buffer_status": buf_status,
                "approved_server_count": len(self.cfg.approved_servers),
            },
        )

    def _handle_revocation(self, base_dir: Path | None) -> str:
        self.revoked = True
        self.cfg.revoked = True
        clear_credential_for_config(self.cfg, self.cfg_path)
        save_config(self.cfg, self.cfg_path)
        self.stop_event.set()
        self.last_error = "agent_revoked"
        self._record_state("revoked", base_dir)
        return "revoked"

    def run_once(self) -> str:
        base_dir = self.cfg_path.parent if self.cfg_path else None
        if self.cfg.revoked or self.revoked:
            self.revoked = True
            self.stop_event.set()
            self._record_state("revoked", base_dir)
            return "revoked"

        cred = get_credential_for_config(self.cfg, self.cfg_path)
        if not cred:
            self._record_state("not_enrolled", base_dir)
            return "not_enrolled"

        client = AgentApiClient(self.cfg.api_url, cred)
        submissions: list[dict[str, Any]] = []

        for approved in self.cfg.approved_servers:
            presence = inspect_approved_server_presence(approved)
            if presence.status == "removed":
                submissions.append(build_tombstone_submission(approved, presence.reason))
                continue
            if presence.status == "unreadable":
                submissions.append(build_unreadable_submission(approved, presence.reason))
                continue
            srv = presence.server
            if srv is None:
                continue
            try:
                proto, tools, errs = enumerate_local_server(srv, approved=approved)
                submissions.append(
                    build_sanitized_submission(
                        srv, protocol_version=proto, tools=tools, errors=errs, approved=approved
                    )
                )
            except ApprovalDriftError as exc:
                submissions.append(
                    build_sanitized_submission(
                        srv,
                        protocol_version=None,
                        tools=[],
                        errors=[f"approval_drift: {exc}"],
                        approved=approved,
                    )
                )

        try:
            client.heartbeat(server_count=len(self.cfg.approved_servers))
            flush_offline_buffer(client, base_dir=base_dir)
            if submissions:
                client.submit_inventory(submissions, trigger_scan=self.trigger_scan)
            self._backoff = 2.0
            self.consecutive_failures = 0
            self.last_error = None
            self._record_state("synced", base_dir)
            return "synced"
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code in {401, 403}:
                return self._handle_revocation(base_dir)
            if submissions:
                append_offline_buffer(submissions, trigger_scan=self.trigger_scan, base_dir=base_dir)
            self.consecutive_failures += 1
            self.last_error = f"http_error:{exc.response.status_code}"
            self._record_state(self.last_error, base_dir)
            return self.last_error
        except httpx.HTTPError as exc:
            if submissions:
                append_offline_buffer(submissions, trigger_scan=self.trigger_scan, base_dir=base_dir)
            self.consecutive_failures += 1
            self.last_error = f"network_error:{type(exc).__name__}"
            self._record_state("offline_buffered", base_dir)
            return "offline_buffered"

    def run_forever(self) -> None:
        def _handle_sig(_signum: int, _frame: Any) -> None:
            self.stop_event.set()

        try:
            signal.signal(signal.SIGINT, _handle_sig)
            signal.signal(signal.SIGTERM, _handle_sig)
        except ValueError:
            pass

        base_dir = self.cfg_path.parent if self.cfg_path else None
        while not self.stop_event.is_set():
            try:
                status = self.run_once()
            except Exception as exc:
                self.consecutive_failures += 1
                self.last_error = f"unexpected_error:{type(exc).__name__}"
                _logger.exception("Unhandled exception in agent sync cycle")
                self._record_state(self.last_error, base_dir)
                status = self.last_error
            if self.revoked:
                break
            wait_s = self.interval_seconds if status == "synced" else min(self._backoff, self.max_backoff_seconds)
            if status != "synced":
                self._backoff = min(self._backoff * 2.0, self.max_backoff_seconds)
            self.stop_event.wait(timeout=wait_s)
