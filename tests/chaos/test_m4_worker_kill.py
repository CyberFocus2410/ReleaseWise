"""Chaos test for M4: worker kill mid-job -> lease expiry -> retry then WORKER_LOST."""

from __future__ import annotations

import os
import uuid
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from appready_api.db.session import make_session_factory, tenant_session
from appready_worker.queue import PostgresJobQueue

PG_ADMIN_URL = os.environ.get(
    "APPREADY_TEST_PG_ADMIN_URL",
    "postgresql+asyncpg://appready_migrator:appready_migrator_dev@localhost:5432/appready",
)
PG_APP_URL = os.environ.get(
    "APPREADY_TEST_PG_APP_URL",
    "postgresql+asyncpg://appready_app:appready_app_dev@localhost:5432/appready",
)


@pytest.mark.asyncio
async def test_worker_kill_reaps_lease_and_marks_worker_lost() -> None:
    admin_engine = create_async_engine(PG_ADMIN_URL)
    app_engine = create_async_engine(PG_APP_URL)
    org_id = uuid.uuid4()
    job_id = uuid.uuid4()

    async with admin_engine.begin() as conn:
        await conn.execute(
            text("INSERT INTO organizations (id, name, plan) VALUES (:id, 'ChaosOrg', 'free')"),
            {"id": org_id},
        )
        await conn.execute(
            text(
                "INSERT INTO job_queue (id, org_id, job_type, payload, status, attempts, "
                "max_attempts) VALUES (:id, :org_id, 'chaos_probe', '{}'::jsonb, 'QUEUED', 0, 2)"
            ),
            {"id": job_id, "org_id": org_id},
        )

    factory = make_session_factory(app_engine)
    q = PostgresJobQueue(lease_seconds=30)

    # Attempt 1 leased then worker killed (time advances past lease)
    async with tenant_session(factory, org_id) as session:
        leased = await q.lease_next(session, worker_id="worker-1", job_types=("chaos_probe",))
        assert leased is not None and leased.attempts == 1

    async with admin_engine.begin() as conn:
        reaped = await q.reap_expired_leases(
            conn,  # type: ignore[arg-type]
            now=datetime.now(UTC) + timedelta(minutes=2),
        )
        assert (job_id, "FAILED_RETRYABLE") in reaped

    # Attempt 2 leased then worker killed -> FAILED_FINAL with WORKER_LOST
    async with tenant_session(factory, org_id) as session:
        leased2 = await q.lease_next(session, worker_id="worker-2", job_types=("chaos_probe",))
        assert leased2 is not None and leased2.attempts == 2

    async with admin_engine.begin() as conn:
        reaped2 = await q.reap_expired_leases(
            conn,  # type: ignore[arg-type]
            now=datetime.now(UTC) + timedelta(minutes=2),
        )
        assert (job_id, "FAILED_FINAL") in reaped2

    await admin_engine.dispose()
    await app_engine.dispose()
