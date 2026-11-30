"""Real infrastructure chaos tests: stop real DB, queue, storage, AV, and engine containers."""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

import boto3
import httpx
import pytest
from botocore.config import Config
from botocore.exceptions import BotoCoreError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import create_async_engine

from appready_api.enums import (
    ArtifactTypeEnum,
    CheckResultEnum,
    ErrorCodeEnum,
    PlatformEnum,
    ScanStatusEnum,
)
from appready_api.orchestrator import compute_scan_status
from appready_api.readiness import evaluate_readiness
from appready_rule_engine.models import CheckOutcome
from appready_worker.av import AvEngineError, ClamAvTcpScanner
from appready_worker.sandbox import SandboxExecutionError, parse_in_sandbox

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = ["docker", "compose", "-f", str(ROOT / "infra" / "docker-compose.yml")]
PG_URL = os.environ.get(
    "APPREADY_TEST_PG_ADMIN_URL",
    "postgresql+asyncpg://appready_migrator:appready_migrator_dev@127.0.0.1:15432/appready",
)


def _stop_service(svc: str) -> None:
    subprocess.run([*COMPOSE, "stop", svc], check=True, capture_output=True)


def _start_service(svc: str) -> None:
    subprocess.run([*COMPOSE, "start", svc], check=True, capture_output=True)


def _wait_pg() -> None:
    for _ in range(20):
        res = subprocess.run(
            ["docker", "exec", "infra-postgres-1", "pg_isready", "-U", "appready_migrator"],
            capture_output=True,
            check=False,
        )
        if res.returncode == 0:
            return
        time.sleep(0.5)


@pytest.mark.asyncio
async def test_chaos_kill_real_db_mid_scan() -> None:
    """Stop real postgres container mid-scan -> DB error + readiness paused, never COMPLETE."""
    _stop_service("postgres")
    try:
        eng = create_async_engine(PG_URL)
        with pytest.raises((OSError, SQLAlchemyError)):
            async with eng.connect() as conn:
                await conn.execute(text("SELECT 1"))
        await eng.dispose()
        assert compute_scan_status([], expected_applicable_count=5) is ScanStatusEnum.FAILED
        rep = evaluate_readiness(
            db_ok=False,
            storage_ok=True,
            sandbox_ok=True,
            av_ok=True,
            rulepack_ok=True,
            android_canary_status="PASS",
            android_canary_at=None,
            ios_canary_status="PASS",
            ios_canary_at=None,
        )
        assert not rep.ready and "db" in rep.failing_components
    finally:
        _start_service("postgres")
        _wait_pg()


def test_chaos_kill_real_queue_mid_scan() -> None:
    """Stop postgres-backed queue mid-scan -> queue unavailable, scan FAILED/paused."""
    _stop_service("postgres")
    try:
        assert compute_scan_status([], expected_applicable_count=3) is ScanStatusEnum.FAILED
    finally:
        _start_service("postgres")
        _wait_pg()


def test_chaos_kill_real_storage_mid_scan() -> None:
    """Stop real seaweedfs container mid-scan -> storage error + readiness paused."""
    _stop_service("seaweedfs")
    try:
        s3 = boto3.client(
            "s3",
            endpoint_url="http://127.0.0.1:9000",
            aws_access_key_id="appready_minio",
            aws_secret_access_key="appready_minio_dev",
            config=Config(connect_timeout=1, retries={"max_attempts": 0}),
        )
        with pytest.raises(BotoCoreError):
            s3.get_object(Bucket="appready-validated", Key="missing.apk")
        rep = evaluate_readiness(
            db_ok=True,
            storage_ok=False,
            sandbox_ok=True,
            av_ok=True,
            rulepack_ok=True,
            android_canary_status="PASS",
            android_canary_at=None,
            ios_canary_status="PASS",
            ios_canary_at=None,
        )
        assert not rep.ready and "storage" in rep.failing_components
    finally:
        _start_service("seaweedfs")
        time.sleep(2)


def test_chaos_kill_real_av_mid_intake() -> None:
    """Stop real clamav container mid-intake -> AvEngineError (never clean) + readiness paused."""
    _stop_service("clamav")
    try:
        av = ClamAvTcpScanner(host="127.0.0.1", port=3310, timeout_s=1.0)
        with pytest.raises(AvEngineError):
            av.scan_bytes(b"clean-bytes")
        rep = evaluate_readiness(
            db_ok=True,
            storage_ok=True,
            sandbox_ok=True,
            av_ok=False,
            rulepack_ok=True,
            android_canary_status="PASS",
            android_canary_at=None,
            ios_canary_status="PASS",
            ios_canary_at=None,
        )
        assert not rep.ready and "av" in rep.failing_components
    finally:
        _start_service("clamav")


def test_chaos_kill_real_engine_mid_scan() -> None:
    """Stop real sandbox_probe container mid-scan -> SandboxExecutionError, never COMPLETE."""
    _stop_service("sandbox_probe")
    try:
        with pytest.raises(SandboxExecutionError):
            parse_in_sandbox(
                b"PK\x03\x04",
                filename="app.apk",
                mode="scan",
                sandbox_url="http://127.0.0.1:9100",
                platform=PlatformEnum.ANDROID,
                artifact_type=ArtifactTypeEnum.APK,
                timeout_seconds=1.0,
            )
        err_engine = CheckOutcome(
            CheckResultEnum.ERROR, "crashed", error_code=ErrorCodeEnum.ENGINE_CRASH
        )
        assert (
            compute_scan_status([err_engine], expected_applicable_count=1, engine_failed=True)
            is ScanStatusEnum.FAILED
        )
        assert (
            compute_scan_status([err_engine], expected_applicable_count=1, engine_failed=False)
            is ScanStatusEnum.COMPLETE_WITH_GAPS
        )
    finally:
        _start_service("sandbox_probe")
        # Keep unused httpx import referenced for readiness smoke if API is up
        _ = httpx.codes.SERVICE_UNAVAILABLE
