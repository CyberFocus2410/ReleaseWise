"""PostgreSQL-backed job queue with SKIP LOCKED, leases, heartbeats, and retries.

Implements architecture.md §3.4, DEC-011, FR-SCN-009, and NFR-REL-003.
"""

from __future__ import annotations

import json
import random
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from appready_api.enums import ErrorCodeEnum, JobStatusEnum


@dataclass(frozen=True)
class LeasedJob:
    id: uuid.UUID
    org_id: uuid.UUID
    job_type: str
    payload: dict[str, Any]
    attempts: int
    max_attempts: int


@dataclass(frozen=True)
class RetryDecision:
    next_status: JobStatusEnum
    error_code: str | None


CAPACITY_RETRY_CAP = 6


def compute_backoff_seconds(
    attempts: int,
    *,
    base_seconds: float = 1.0,
    cap_seconds: float = 30.0,
    jitter: bool = True,
) -> float:
    """Compute bounded exponential backoff with optional jitter for transient retries."""
    exp = min(cap_seconds, base_seconds * (2 ** max(0, attempts - 1)))
    if not jitter:
        return float(exp)
    return float(min(cap_seconds, exp * random.uniform(0.75, 1.25)))


def compute_failure_transition(
    *,
    attempts: int,
    max_attempts: int,
    error_code: ErrorCodeEnum,
    retryable: bool,
) -> RetryDecision:
    """Determine next job state on failure (FR-SCN-009).

    Deterministic errors (e.g. PARSE_FAILURE) never retry.
    Transient errors (e.g. WORKER_LOST) retry up to max_attempts, then FAILED_FINAL.
    """
    if not retryable:
        return RetryDecision(next_status=JobStatusEnum.FAILED_FINAL, error_code=error_code.value)
    if attempts < max_attempts:
        return RetryDecision(
            next_status=JobStatusEnum.FAILED_RETRYABLE, error_code=error_code.value
        )
    return RetryDecision(next_status=JobStatusEnum.FAILED_FINAL, error_code=error_code.value)


class PostgresJobQueue:
    """Transactional Postgres job queue using SELECT ... FOR UPDATE SKIP LOCKED."""

    def __init__(self, *, lease_seconds: int = 60) -> None:
        self._lease_seconds = lease_seconds

    async def lease_next(
        self,
        session: AsyncSession,
        *,
        worker_id: str,
        now: datetime | None = None,
        job_types: tuple[str, ...] | None = None,
    ) -> LeasedJob | None:
        current = now or datetime.now(UTC)
        lease_until = current + timedelta(seconds=self._lease_seconds)
        type_filter = "AND job_type = ANY(:job_types)" if job_types else ""
        params: dict[str, Any] = {
            "worker_id": worker_id,
            "lease_until": lease_until,
            "now": current,
        }
        if job_types:
            params["job_types"] = list(job_types)
        row = (
            await session.execute(
                text(
                    f"""
                    WITH next_job AS (
                        SELECT id
                        FROM job_queue
                        WHERE (
                            status = 'QUEUED'
                            OR (
                                status = 'FAILED_RETRYABLE'
                                AND (lease_expires_at IS NULL OR lease_expires_at <= :now)
                            )
                        )
                        {type_filter}
                        ORDER BY created_at ASC
                        FOR UPDATE SKIP LOCKED
                        LIMIT 1
                    )
                    UPDATE job_queue q
                    SET status = 'LEASED',
                        locked_by = :worker_id,
                        lease_expires_at = :lease_until,
                        attempts = q.attempts + 1
                    FROM next_job
                    WHERE q.id = next_job.id
                    RETURNING q.id, q.org_id, q.job_type, q.payload, q.attempts, q.max_attempts
                    """
                ),
                params,
            )
        ).first()
        if row is None:
            return None
        return LeasedJob(
            id=row[0],
            org_id=row[1],
            job_type=row[2],
            payload=row[3],
            attempts=row[4],
            max_attempts=row[5],
        )

    async def mark_running(
        self, session: AsyncSession, *, job_id: uuid.UUID, worker_id: str
    ) -> None:
        await session.execute(
            text(
                "UPDATE job_queue SET status = 'RUNNING' "
                "WHERE id = :job_id AND locked_by = :worker_id"
            ),
            {"job_id": job_id, "worker_id": worker_id},
        )

    async def heartbeat(
        self,
        session: AsyncSession,
        *,
        job_id: uuid.UUID,
        worker_id: str,
        now: datetime | None = None,
    ) -> None:
        current = now or datetime.now(UTC)
        lease_until = current + timedelta(seconds=self._lease_seconds)
        await session.execute(
            text(
                "UPDATE job_queue SET lease_expires_at = :lease_until "
                "WHERE id = :job_id AND locked_by = :worker_id AND status IN ('LEASED', 'RUNNING')"
            ),
            {"job_id": job_id, "worker_id": worker_id, "lease_until": lease_until},
        )

    async def mark_succeeded(
        self, session: AsyncSession, *, job_id: uuid.UUID, worker_id: str
    ) -> None:
        await session.execute(
            text(
                "UPDATE job_queue SET status = 'SUCCEEDED', lease_expires_at = NULL "
                "WHERE id = :job_id AND locked_by = :worker_id"
            ),
            {"job_id": job_id, "worker_id": worker_id},
        )

    async def mark_failed(
        self,
        session: AsyncSession,
        *,
        job_id: uuid.UUID,
        attempts: int,
        max_attempts: int,
        error_code: ErrorCodeEnum,
        retryable: bool,
        backoff_until: datetime | None = None,
    ) -> RetryDecision:
        decision = compute_failure_transition(
            attempts=attempts,
            max_attempts=max_attempts,
            error_code=error_code,
            retryable=retryable,
        )
        next_lease = (
            backoff_until if decision.next_status == JobStatusEnum.FAILED_RETRYABLE else None
        )
        await session.execute(
            text(
                "UPDATE job_queue SET status = :status, error_code = :err, "
                "lease_expires_at = :next_lease, locked_by = NULL WHERE id = :job_id"
            ),
            {
                "job_id": job_id,
                "status": decision.next_status.value,
                "err": decision.error_code,
                "next_lease": next_lease,
            },
        )
        return decision

    async def mark_capacity_retry(
        self,
        session: AsyncSession,
        *,
        job_id: uuid.UUID,
        error_code: ErrorCodeEnum,
        backoff_until: datetime,
        max_capacity_retries: int = CAPACITY_RETRY_CAP,
    ) -> tuple[RetryDecision, int]:
        """Re-queue a capacity-limited (429) job without consuming failure retry attempts."""
        row = (
            await session.execute(
                text("SELECT payload FROM job_queue WHERE id = :job_id FOR UPDATE"),
                {"job_id": job_id},
            )
        ).one()
        payload = dict(row[0] or {})
        cap_retries = int(payload.get("_capacity_retries", 0)) + 1
        payload["_capacity_retries"] = cap_retries
        if cap_retries < max_capacity_retries:
            decision = RetryDecision(
                next_status=JobStatusEnum.FAILED_RETRYABLE, error_code=error_code.value
            )
            next_lease: datetime | None = backoff_until
        else:
            decision = RetryDecision(
                next_status=JobStatusEnum.FAILED_FINAL, error_code=error_code.value
            )
            next_lease = None
        await session.execute(
            text(
                "UPDATE job_queue SET status = :status, error_code = :err, "
                "attempts = GREATEST(0, attempts - 1), payload = CAST(:payload AS jsonb), "
                "lease_expires_at = :next_lease, locked_by = NULL WHERE id = :job_id"
            ),
            {
                "job_id": job_id,
                "status": decision.next_status.value,
                "err": decision.error_code,
                "payload": json.dumps(payload),
                "next_lease": next_lease,
            },
        )
        return decision, cap_retries

    async def reap_expired_leases(
        self,
        session: AsyncSession,
        *,
        now: datetime | None = None,
    ) -> list[tuple[uuid.UUID, str]]:
        """Reclaim jobs whose worker stopped heartbeating (NFR-REL-003).

        Jobs with attempts < max_attempts become FAILED_RETRYABLE; otherwise FAILED_FINAL
        with error_code = WORKER_LOST.
        """
        current = now or datetime.now(UTC)
        rows = (
            await session.execute(
                text(
                    """
                    UPDATE job_queue
                    SET status = CASE
                            WHEN attempts < max_attempts THEN 'FAILED_RETRYABLE'
                            ELSE 'FAILED_FINAL'
                        END,
                        error_code = 'WORKER_LOST',
                        lease_expires_at = NULL,
                        locked_by = NULL
                    WHERE status IN ('LEASED', 'RUNNING')
                      AND lease_expires_at IS NOT NULL
                      AND lease_expires_at < :now
                    RETURNING id, status
                    """
                ),
                {"now": current},
            )
        ).fetchall()
        return [(r[0], str(r[1])) for r in rows]
