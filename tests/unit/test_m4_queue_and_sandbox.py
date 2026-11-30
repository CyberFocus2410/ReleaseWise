"""Unit tests for M4 Postgres job queue state transitions and sandbox controls."""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

from appready_api.enums import ErrorCodeEnum, JobStatusEnum
from appready_worker.queue import compute_failure_transition
from appready_worker.sandbox import (
    SandboxExecutionError,
    SandboxLimits,
    run_sandboxed_command,
    verify_egress_denied,
)


def test_retry_policy_retries_transient_up_to_max_then_fails_final() -> None:
    d1 = compute_failure_transition(
        attempts=1,
        max_attempts=2,
        error_code=ErrorCodeEnum.WORKER_LOST,
        retryable=True,
    )
    assert d1.next_status is JobStatusEnum.FAILED_RETRYABLE
    assert d1.error_code == "WORKER_LOST"

    d2 = compute_failure_transition(
        attempts=2,
        max_attempts=2,
        error_code=ErrorCodeEnum.WORKER_LOST,
        retryable=True,
    )
    assert d2.next_status is JobStatusEnum.FAILED_FINAL
    assert d2.error_code == "WORKER_LOST"


def test_deterministic_parse_failure_never_retries() -> None:
    d = compute_failure_transition(
        attempts=1,
        max_attempts=2,
        error_code=ErrorCodeEnum.PARSE_FAILURE,
        retryable=False,
    )
    assert d.next_status is JobStatusEnum.FAILED_FINAL
    assert d.error_code == "PARSE_FAILURE"


def test_sandbox_timeout_maps_to_engine_timeout(tmp_path: Path) -> None:
    with pytest.raises(SandboxExecutionError) as exc_info:
        run_sandboxed_command(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            workdir=tmp_path,
            limits=SandboxLimits(timeout_seconds=1),
        )
    assert exc_info.value.error_code is ErrorCodeEnum.ENGINE_TIMEOUT


def test_sandbox_strips_host_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APPREADY_SUPER_SECRET", "do-not-leak")
    script = "import os; print(os.environ.get('APPREADY_SUPER_SECRET', 'CLEAN'))"
    out = run_sandboxed_command(
        [sys.executable, "-c", script],
        workdir=tmp_path,
    )
    assert out.decode("utf-8").strip() == "CLEAN"


def test_egress_probe_detects_open_vs_blocked_port() -> None:
    # Closed loopback port -> egress denied (True)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        closed_port = s.getsockname()[1]
    assert verify_egress_denied(probe_host="127.0.0.1", probe_port=closed_port, timeout_seconds=0.5)

    # Open loopback listener -> egress NOT denied (False)
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        open_port = srv.getsockname()[1]
        assert not verify_egress_denied(
            probe_host="127.0.0.1", probe_port=open_port, timeout_seconds=0.5
        )


def test_k8s_sandbox_manifests_enforce_gvisor_and_deny_all_egress() -> None:
    root = Path(__file__).resolve().parents[2]
    netpol = (root / "infra" / "sandbox" / "worker-network-policy.yaml").read_text("utf-8")
    assert "egress: []" in netpol
    assert "ingress: []" in netpol

    podsec = (root / "infra" / "sandbox" / "worker-pod-security.yaml").read_text("utf-8")
    assert "runtimeClassName: gvisor" in podsec
    assert "readOnlyRootFilesystem: true" in podsec
    assert "runAsNonRoot: true" in podsec
    assert "- ALL" in podsec
