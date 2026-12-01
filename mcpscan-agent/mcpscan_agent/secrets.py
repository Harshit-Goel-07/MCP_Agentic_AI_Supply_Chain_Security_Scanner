"""OS-backed credential storage (Windows DPAPI, macOS Keychain, Linux Secret Service) & TLS guard."""

from __future__ import annotations

import base64
import contextlib
import getpass
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

_KEYCHAIN_SERVICE = "mcpscan-agent"


class CredentialStoreUnavailableError(RuntimeError):
    """Raised when no secure OS credential store is available and fallback is disallowed."""


def is_production_mode() -> bool:
    """Return True when agent production mode is enforced via environment."""
    val = os.environ.get("MCPSCAN_AGENT_PRODUCTION", "").strip().lower()
    return val in {"1", "true", "yes", "production"}


def restrict_file_permissions(path: Path) -> None:
    """Restrict file permissions to current user on POSIX (0600) and Windows (ACL)."""
    if os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    elif os.name == "nt":
        icacls = shutil.which("icacls")
        if icacls:
            user = os.environ.get("USERNAME") or getpass.getuser()
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                subprocess.run(
                    [icacls, str(path), "/inheritance:r", "/grant:r", f"{user}:(R,W)"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )


def validate_api_url(api_url: str, *, allow_insecure_http: bool = False) -> str:
    """Require HTTPS for non-local API URLs; allow HTTP only for localhost/127.0.0.1/::1 or explicit dev."""
    parsed = urlsplit(api_url.strip())
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    is_local = host in {"localhost", "127.0.0.1", "::1"}
    if scheme == "https":
        return api_url.rstrip("/")
    if scheme == "http" and (is_local or allow_insecure_http):
        return api_url.rstrip("/")
    raise ValueError(
        f"Non-local MCPScan API URL '{api_url}' must use HTTPS (pass --allow-insecure-http only for local dev)."
    )


def _dpapi_protect(data: bytes) -> bytes:
    import ctypes
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):  # noqa: N801
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = (ctypes.c_byte * len(data))(*data)
    in_blob = _DATA_BLOB(len(data), buf)
    out_blob = _DATA_BLOB()
    if not crypt32.CryptProtectData(
        ctypes.byref(in_blob), "mcpscan-agent", None, None, None, 0, ctypes.byref(out_blob)
    ):
        raise OSError("Windows DPAPI CryptProtectData failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    import ctypes
    from ctypes import wintypes

    class _DATA_BLOB(ctypes.Structure):  # noqa: N801
        _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]

    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    buf = (ctypes.c_byte * len(data))(*data)
    in_blob = _DATA_BLOB(len(data), buf)
    out_blob = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(
        ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)
    ):
        raise OSError("Windows DPAPI CryptUnprotectData failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_path(base_dir: Path) -> Path:
    return base_dir / "credential.dpapi"


def detect_credential_store_status() -> dict[str, Any]:
    """Inspect OS credential backend availability without mutating state."""
    if os.name == "nt":
        return {"platform": "windows", "backend": "windows-dpapi", "secure_store_available": True}
    if sys.platform == "darwin":
        has_security = bool(shutil.which("security"))
        return {
            "platform": "macos",
            "backend": "macos-keychain" if has_security else "unavailable",
            "secure_store_available": has_security,
        }
    has_secret_tool = bool(shutil.which("secret-tool"))
    return {
        "platform": sys.platform,
        "backend": "linux-secret-service" if has_secret_tool else "unavailable",
        "secure_store_available": has_secret_tool,
    }


def store_agent_credential(
    base_dir: Path,
    account: str,
    secret: str,
    *,
    allow_file_fallback: bool = False,
    production_mode: bool | None = None,
) -> str:
    """Persist agent credential in OS-backed storage; fail closed unless fallback is explicitly opted in."""
    prod = is_production_mode() if production_mode is None else production_mode
    base_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        protected = _dpapi_protect(secret.encode("utf-8"))
        dpapi_file = _dpapi_path(base_dir)
        dpapi_file.write_text(base64.b64encode(protected).decode("ascii"), encoding="utf-8")
        restrict_file_permissions(dpapi_file)
        return "windows-dpapi"

    if sys.platform == "darwin" and shutil.which("security"):
        res = subprocess.run(
            ["security", "add-generic-password", "-U", "-a", account, "-s", _KEYCHAIN_SERVICE, "-w", secret],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            return "macos-keychain"

    if shutil.which("secret-tool"):
        res = subprocess.run(
            ["secret-tool", "store", "--label=MCPScan Agent", "service", _KEYCHAIN_SERVICE, "account", account],
            input=secret,
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            return "linux-secret-service"

    if prod or not allow_file_fallback:
        raise CredentialStoreUnavailableError(
            "No secure OS credential store is available (Secret Service / Keychain unavailable). "
            "In non-production headless environments, explicitly opt in with --allow-insecure-file-cred-store."
        )

    fallback = base_dir / ".credential.secret"
    fallback.write_text(secret, encoding="utf-8")
    restrict_file_permissions(fallback)
    return "restricted-file-0600"


def load_agent_credential(
    base_dir: Path,
    account: str,
    *,
    allow_file_fallback: bool = False,
    production_mode: bool | None = None,
) -> str | None:
    """Load agent credential from OS-backed storage."""
    prod = is_production_mode() if production_mode is None else production_mode
    if os.name == "nt":
        p = _dpapi_path(base_dir)
        if not p.is_file():
            return None
        raw = base64.b64decode(p.read_text(encoding="utf-8").strip())
        return _dpapi_unprotect(raw).decode("utf-8")

    if sys.platform == "darwin" and shutil.which("security"):
        res = subprocess.run(
            ["security", "find-generic-password", "-a", account, "-s", _KEYCHAIN_SERVICE, "-w"],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0:
            return res.stdout.strip()

    if shutil.which("secret-tool"):
        res = subprocess.run(
            ["secret-tool", "lookup", "service", _KEYCHAIN_SERVICE, "account", account],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()

    fallback = base_dir / ".credential.secret"
    if fallback.is_file() and allow_file_fallback and not prod:
        return fallback.read_text(encoding="utf-8").strip()
    return None


def delete_agent_credential(base_dir: Path, account: str) -> None:
    """Remove stored agent credential from OS-backed storage."""
    if os.name == "nt":
        p = _dpapi_path(base_dir)
        if p.is_file():
            p.unlink()
    elif sys.platform == "darwin" and shutil.which("security"):
        subprocess.run(
            ["security", "delete-generic-password", "-a", account, "-s", _KEYCHAIN_SERVICE],
            capture_output=True,
            text=True,
        )
    elif shutil.which("secret-tool"):
        subprocess.run(
            ["secret-tool", "clear", "service", _KEYCHAIN_SERVICE, "account", account],
            capture_output=True,
            text=True,
        )
    fallback = base_dir / ".credential.secret"
    if fallback.is_file():
        fallback.unlink()
