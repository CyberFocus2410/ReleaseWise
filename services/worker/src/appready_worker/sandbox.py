"""Worker sandbox execution & egress-denial verification (architecture.md §7.2, T-03, T-04)."""

from __future__ import annotations

import os
import socket
import subprocess
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import httpx

from appready_api.enums import ArtifactTypeEnum, ErrorCodeEnum, PlatformEnum
from appready_worker.intake import IntakeError


@dataclass(frozen=True)
class SandboxLimits:
    timeout_seconds: int = 300
    max_output_bytes: int = 1024 * 1024


class SandboxExecutionError(Exception):
    """Raised when a sandboxed subprocess fails, times out, or exceeds limits."""

    def __init__(
        self, error_code: ErrorCodeEnum, detail: str, *, http_status: int | None = None
    ) -> None:
        super().__init__(detail)
        self.error_code = error_code
        self.detail = detail
        self.http_status = http_status


def verify_egress_denied(
    *,
    probe_host: str = "1.1.1.1",
    probe_port: int = 443,
    timeout_seconds: float = 1.5,
) -> bool:
    """Return True iff outbound network egress is blocked (architecture.md §7.2, T-04)."""
    try:
        with socket.create_connection((probe_host, probe_port), timeout=timeout_seconds):
            return False
    except OSError:
        return True


@dataclass(frozen=True)
class EgressProbeReport:
    all_blocked: bool
    blocked_targets: tuple[str, ...]
    leaked_targets: tuple[str, ...]


def _sandbox_headers(extra: dict[str, str] | None = None) -> dict[str, str]:
    hdrs: dict[str, str] = {}
    token = os.environ.get("APPREADY_SANDBOX_TOKEN", "")
    if token:
        hdrs["X-Sandbox-Token"] = token
    if extra:
        hdrs.update(extra)
    return hdrs


def _probe_via_sandbox_api(sandbox_url: str, timeout_seconds: float) -> EgressProbeReport:
    """Query the narrow /egress-probe endpoint inside the networkless sandbox container."""
    try:
        resp = httpx.get(
            f"{sandbox_url.rstrip('/')}/egress-probe",
            headers=_sandbox_headers(),
            timeout=max(5.0, timeout_seconds * 6),
        )
        resp.raise_for_status()
        data = resp.json()
    except (httpx.HTTPError, ValueError):
        return EgressProbeReport(
            all_blocked=False,
            blocked_targets=(),
            leaked_targets=(f"sandbox_api_unreachable:{sandbox_url}",),
        )
    blocked = tuple(str(x) for x in data.get("blocked", ()))
    leaked = tuple(str(x) for x in data.get("leaked", ()))
    return EgressProbeReport(
        all_blocked=len(leaked) == 0,
        blocked_targets=blocked,
        leaked_targets=leaked,
    )


def _stream_file(path: Path, chunk_size: int = 1024 * 1024) -> Iterator[bytes]:
    with path.open("rb") as fp:
        while True:
            chunk = fp.read(chunk_size)
            if not chunk:
                break
            yield chunk


def parse_in_sandbox(
    raw_or_path: bytes | Path,
    *,
    filename: str,
    mode: str,
    sandbox_url: str,
    platform: PlatformEnum = PlatformEnum.ANDROID,
    artifact_type: ArtifactTypeEnum = ArtifactTypeEnum.APK,
    timeout_seconds: float = 30.0,
) -> dict[str, object]:
    """Stream artifact bytes over narrow HTTP API to the networkless sandbox container."""
    headers = _sandbox_headers(
        {
            "Content-Type": "application/octet-stream",
            "X-Filename": filename,
            "X-Mode": mode,
            "X-Platform": platform.value,
            "X-Artifact-Type": artifact_type.value,
        }
    )
    if isinstance(raw_or_path, Path):
        headers["Content-Length"] = str(raw_or_path.stat().st_size)
        body: bytes | Iterator[bytes] = _stream_file(raw_or_path)
    else:
        body = raw_or_path
    try:
        resp = httpx.post(
            f"{sandbox_url.rstrip('/')}/parse",
            content=body,
            headers=headers,
            timeout=timeout_seconds,
        )
    except httpx.HTTPError as exc:
        raise SandboxExecutionError(
            ErrorCodeEnum.ENGINE_CRASH, f"Sandbox parse request failed: {exc}"
        ) from exc

    if resp.status_code == 422:
        err = resp.json()
        raise IntakeError(str(err["code"]), str(err["detail"]), stage=str(err["stage"]))
    if resp.status_code in (413, 429, 507):
        raise SandboxExecutionError(
            ErrorCodeEnum.RESOURCE_LIMIT,
            f"RESOURCE_LIMIT (HTTP {resp.status_code}): {resp.text}",
            http_status=resp.status_code,
        )
    if resp.status_code == 504:
        raise SandboxExecutionError(
            ErrorCodeEnum.ENGINE_TIMEOUT,
            "Sandbox parse timed out (HTTP 504)",
            http_status=resp.status_code,
        )
    if resp.status_code != 200:
        raise SandboxExecutionError(
            ErrorCodeEnum.ENGINE_CRASH,
            f"Sandbox parse failed with HTTP {resp.status_code}",
            http_status=resp.status_code,
        )
    data: dict[str, object] = resp.json()
    return data


def verify_all_egress_blocked(
    *, timeout_seconds: float = 1.5, sandbox_url: str | None = None
) -> EgressProbeReport:
    """Probe HTTP, DNS, and cloud-metadata IP from inside the sandboxed worker (FX-2, T-04)."""
    target_url = sandbox_url if sandbox_url is not None else os.environ.get("APPREADY_SANDBOX_URL")
    if target_url:
        return _probe_via_sandbox_api(target_url, timeout_seconds)

    targets = (
        ("http_tcp", "1.1.1.1", 443),
        ("dns_tcp", "8.8.8.8", 53),
        ("metadata_ip", "169.254.169.254", 80),
    )
    blocked: list[str] = []
    leaked: list[str] = []
    for label, host, port in targets:
        if verify_egress_denied(probe_host=host, probe_port=port, timeout_seconds=timeout_seconds):
            blocked.append(f"{label}:{host}:{port}")
        else:
            leaked.append(f"{label}:{host}:{port}")

    try:
        socket.setdefaulttimeout(timeout_seconds)
        socket.getaddrinfo("example.com", 443)
        leaked.append("dns_resolve:example.com")
    except OSError:
        blocked.append("dns_resolve:example.com")

    return EgressProbeReport(
        all_blocked=len(leaked) == 0,
        blocked_targets=tuple(blocked),
        leaked_targets=tuple(leaked),
    )


def run_sandboxed_command(
    cmd: list[str],
    *,
    workdir: Path,
    limits: SandboxLimits | None = None,
) -> bytes:
    """Run a subprocess with stripped environment and strict wall-clock timeout."""
    cfg = limits or SandboxLimits()
    # Strip all host/secret env vars (T-03 / rules.md B.4)
    clean_env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(workdir)}
    try:
        proc = subprocess.run(
            cmd,
            cwd=workdir,
            env=clean_env,
            capture_output=True,
            timeout=cfg.timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SandboxExecutionError(
            ErrorCodeEnum.ENGINE_TIMEOUT,
            f"Sandboxed command exceeded {cfg.timeout_seconds}s timeout.",
        ) from exc
    except OSError as exc:
        raise SandboxExecutionError(
            ErrorCodeEnum.ENGINE_CRASH,
            f"Failed to launch sandboxed command: {exc}",
        ) from exc

    if len(proc.stdout) > cfg.max_output_bytes:
        raise SandboxExecutionError(
            ErrorCodeEnum.RESOURCE_LIMIT,
            "Sandboxed command stdout exceeded resource limit.",
        )
    if proc.returncode != 0:
        raise SandboxExecutionError(
            ErrorCodeEnum.ENGINE_CRASH,
            f"Sandboxed command exited with code {proc.returncode}.",
        )
    return proc.stdout
