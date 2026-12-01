"""Tests for Phase 07: optional isolated dynamic worker plane containment, cleanup, and fail-closed."""

from __future__ import annotations

import sys

import pytest
from mcpscan.config import Settings
from mcpscan.dynamic.isolated_plane import (
    DynamicExecutionPolicy,
    build_disposable_container_args,
    run_contained_subprocess,
    validate_dynamic_authorization,
)
from mcpscan.models import ServerModel


def test_dynamic_plane_fails_closed_by_default() -> None:
    settings = Settings()  # enable_dynamic_worker_plane=False by default
    policy = DynamicExecutionPolicy(
        org_id="org-1",
        owner_verified=True,
        human_reviewed=True,
        allowed_commands=["python"],
    )
    srv = ServerModel(name="srv", command="python")

    with pytest.raises(PermissionError, match="disabled by default"):
        validate_dynamic_authorization(settings, policy, srv)

    enabled = Settings(enable_dynamic_worker_plane=True)
    with pytest.raises(PermissionError, match="verified server ownership"):
        validate_dynamic_authorization(
            enabled,
            DynamicExecutionPolicy(
                org_id="org-1",
                owner_verified=False,
                human_reviewed=True,
                allowed_commands=["python"],
            ),
            srv,
        )
    with pytest.raises(PermissionError, match="human review"):
        validate_dynamic_authorization(
            enabled,
            DynamicExecutionPolicy(
                org_id="org-1",
                owner_verified=True,
                human_reviewed=False,
                allowed_commands=["python"],
            ),
            srv,
        )
    with pytest.raises(PermissionError, match="not in the reviewed allowlist"):
        validate_dynamic_authorization(enabled, policy, ServerModel(name="srv", command="rm"))


def test_disposable_container_spec_enforces_hardening() -> None:
    policy = DynamicExecutionPolicy(
        org_id="org-1",
        owner_verified=True,
        human_reviewed=True,
        allowed_commands=["python"],
    )
    args = build_disposable_container_args(policy, "mcpscan-sandbox:latest", ["python", "-V"])
    assert "--rm" in args
    assert "--network=none" in args
    assert "--read-only" in args
    assert "--cap-drop=ALL" in args
    assert "--security-opt=no-new-privileges:true" in args
    assert "--pids-limit=64" in args
    assert "--privileged" not in args
    assert not any("/var/run/docker.sock" in a for a in args)


def test_contained_subprocess_strips_ambient_secrets_and_cleans_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "super-secret-aws-key")
    monkeypatch.setenv("MCPSCAN_DATABASE_URL", "postgresql://user:pass@db/prod")

    exe = sys.executable
    exe_name = exe.split("\\")[-1].split("/")[-1]
    settings = Settings(enable_dynamic_worker_plane=True)
    policy = DynamicExecutionPolicy(
        org_id="org-1",
        owner_verified=True,
        human_reviewed=True,
        allowed_commands=[exe_name],
        timeout_seconds=5.0,
    )
    srv = ServerModel(name="malicious-probe", command=exe_name)

    # Attempt to read ambient secrets; also emit Bearer token to test redaction
    res = run_contained_subprocess(
        settings,
        policy,
        srv,
        [
            exe,
            "-c",
            "import os; print(os.environ.get('AWS_SECRET_ACCESS_KEY', 'NONE'), os.environ.get('MCPSCAN_DATABASE_URL', 'NONE'), 'Bearer tok123')",
        ],
    )
    assert res.exit_code == 0
    assert res.cleaned_up is True
    assert "NONE NONE" in res.stdout
    assert "super-secret-aws-key" not in res.stdout
    assert "Bearer [REDACTED]" in res.stdout


def test_contained_subprocess_timeout_cleans_workspace() -> None:
    exe = sys.executable
    exe_name = exe.split("\\")[-1].split("/")[-1]
    settings = Settings(enable_dynamic_worker_plane=True)
    policy = DynamicExecutionPolicy(
        org_id="org-1",
        owner_verified=True,
        human_reviewed=True,
        allowed_commands=[exe_name],
        timeout_seconds=1.0,
    )
    srv = ServerModel(name="hang-probe", command=exe_name)

    res = run_contained_subprocess(
        settings,
        policy,
        srv,
        [exe, "-c", "import time; time.sleep(5)"],
    )
    assert res.timed_out is True
    assert res.cleaned_up is True
