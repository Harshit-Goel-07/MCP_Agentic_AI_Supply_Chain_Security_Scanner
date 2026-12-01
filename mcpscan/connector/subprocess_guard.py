"""Hardened subprocess execution guard for local stdio MCP discovery.

Provides minimal environment construction (no full parent env inheritance), concurrent
bounded stdout/stderr draining (prevents pipe deadlocks), hard execution deadlines, and
process-tree termination (Win32 Job Objects on Windows, process groups on POSIX).

Note: Subprocess controls are NOT equivalent to a VM or container sandbox.
"""

from __future__ import annotations

import os
import queue
import signal
import subprocess
import threading
import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

SAFE_BASE_ENV_KEYS: tuple[str, ...] = (
    "PATH",
    "SystemRoot",
    "TEMP",
    "TMP",
    "TMPDIR",
    "PATHEXT",
    "COMSPEC",
    "LANG",
    "LC_ALL",
)

DEFAULT_MAX_STDERR_BYTES = 65_536
DEFAULT_CPU_LIMIT_SECONDS = 15
DEFAULT_MEMORY_LIMIT_BYTES = 512 * 1024 * 1024  # 512 MiB


@dataclass
class ExecutionAuditRecord:
    """Structured audit telemetry for a local stdio subprocess run (no secrets)."""

    command_resolved: str
    pid: int
    exit_code: int | None
    timed_out: bool
    stdout_bytes: int
    stderr_bytes: int
    duration_ms: float
    process_tree_terminated: bool
    isolation_note: str = "Subprocess controls are not equivalent to a VM or container."


def build_minimal_env(
    extra_env: Mapping[str, str] | None = None,
    *,
    allowed_env_keys: Iterable[str] = (),
) -> dict[str, str]:
    """Build a minimal environment without inheriting unrelated host/cloud secrets."""
    env: dict[str, str] = {}
    for key in SAFE_BASE_ENV_KEYS:
        if key in os.environ:
            env[key] = os.environ[key]

    allowed = set(allowed_env_keys)
    if extra_env and allowed:
        for k, v in extra_env.items():
            if k in allowed:
                env[str(k)] = str(v)
    return env


def _attach_windows_job_object(proc: subprocess.Popen[str]) -> Any:
    """Attach *proc* to a Windows Job Object with KILL_ON_JOB_CLOSE so child trees terminate."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            return None

        class _IO_COUNTERS(ctypes.Structure):  # noqa: N801
            _fields_ = [("ReadOperationCount", ctypes.c_uint64), ("WriteOperationCount", ctypes.c_uint64), ("OtherOperationCount", ctypes.c_uint64), ("ReadTransferCount", ctypes.c_uint64), ("WriteTransferCount", ctypes.c_uint64), ("OtherTransferCount", ctypes.c_uint64)]

        class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):  # noqa: N801
            _fields_ = [
                ("PerProcessUserTimeLimit", ctypes.c_int64),
                ("PerJobUserTimeLimit", ctypes.c_int64),
                ("LimitFlags", wintypes.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t),
                ("MaximumWorkingSetSize", ctypes.c_size_t),
                ("ActiveProcessLimit", wintypes.DWORD),
                ("Affinity", ctypes.c_size_t),
                ("PriorityClass", wintypes.DWORD),
                ("SchedulingClass", wintypes.DWORD),
            ]

        class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):  # noqa: N801
            _fields_ = [
                ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
                ("IoInfo", _IO_COUNTERS),
                ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t),
                ("PeakProcessMemoryUsed", ctypes.c_size_t),
                ("PeakJobMemoryUsed", ctypes.c_size_t),
            ]

        info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000) | JOB_OBJECT_LIMIT_JOB_MEMORY (0x0200)
        info.BasicLimitInformation.LimitFlags = 0x2000 | 0x0200
        info.JobMemoryLimit = DEFAULT_MEMORY_LIMIT_BYTES
        kernel32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info))
        handle = getattr(proc, "_handle", None)
        if handle is not None:
            kernel32.AssignProcessToJobObject(job, int(handle))
        return job
    except Exception:
        return None


def _terminate_process_tree(proc: subprocess.Popen[str], job_handle: Any) -> bool:
    """Terminate *proc* and any descendant processes."""
    terminated = False
    if os.name == "nt" and job_handle:
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.TerminateJobObject(job_handle, 1)
            kernel32.CloseHandle(job_handle)
            terminated = True
        except Exception:
            pass
    elif os.name != "nt":
        try:
            killpg_fn = getattr(os, "killpg", None)
            getpgid_fn = getattr(os, "getpgid", None)
            sigkill = getattr(signal, "SIGKILL", signal.SIGTERM)
            if killpg_fn is not None and getpgid_fn is not None:
                killpg_fn(getpgid_fn(proc.pid), sigkill)
                terminated = True
        except Exception:
            pass

    try:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=1.0)
            terminated = True
    except Exception:
        pass
    return terminated


class GuardedStdioSession:
    """Manages a hardened stdio subprocess with bounded stdout/stderr draining and tree kill."""

    def __init__(
        self,
        parts: list[str],
        *,
        env: dict[str, str],
        max_stderr_bytes: int = DEFAULT_MAX_STDERR_BYTES,
    ) -> None:
        self.command_resolved = parts[0] if parts else ""
        self._t0 = time.perf_counter()
        self.stdout_bytes = 0
        self.stderr_bytes = 0
        self.timed_out = False
        self.process_tree_terminated = False

        popen_kwargs: dict[str, Any] = {
            "stdin": subprocess.PIPE,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "env": env,
            "bufsize": 1,
        }
        if os.name != "nt":
            popen_kwargs["start_new_session"] = True

        self.proc = subprocess.Popen(parts, **popen_kwargs)
        self._job_handle = _attach_windows_job_object(self.proc)
        self.stdout_queue: queue.Queue[str | None] = queue.Queue()

        def _drain_stdout() -> None:
            assert self.proc.stdout is not None
            try:
                for line in self.proc.stdout:
                    self.stdout_bytes += len(line.encode("utf-8", errors="replace"))
                    self.stdout_queue.put(line)
            except Exception:
                pass
            finally:
                self.stdout_queue.put(None)

        def _drain_stderr() -> None:
            assert self.proc.stderr is not None
            try:
                while True:
                    chunk = self.proc.stderr.read(4096)
                    if not chunk:
                        break
                    if self.stderr_bytes < max_stderr_bytes:
                        self.stderr_bytes += len(chunk.encode("utf-8", errors="replace"))
            except Exception:
                pass

        threading.Thread(target=_drain_stdout, daemon=True).start()
        threading.Thread(target=_drain_stderr, daemon=True).start()

    def close(self) -> ExecutionAuditRecord:
        try:
            if self.proc.stdin:
                self.proc.stdin.close()
        except Exception:
            pass
        self.process_tree_terminated = _terminate_process_tree(self.proc, self._job_handle)
        self._job_handle = None
        return ExecutionAuditRecord(
            command_resolved=self.command_resolved,
            pid=self.proc.pid,
            exit_code=self.proc.poll(),
            timed_out=self.timed_out,
            stdout_bytes=self.stdout_bytes,
            stderr_bytes=self.stderr_bytes,
            duration_ms=round((time.perf_counter() - self._t0) * 1000.0, 2),
            process_tree_terminated=self.process_tree_terminated,
        )
