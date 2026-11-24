"""Observability metrics registry, §7.5 alerts, rate limiter, and retention receipts."""

from __future__ import annotations

import hashlib
import json
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Protocol

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from appready_api.db.models import Build, OrgSettings


class ObjectDeleter(Protocol):
    def delete_object(self, bucket: str, key: str) -> None: ...


@dataclass
class MetricsRegistry:
    """In-process Prometheus-compatible metrics matching architecture.md §7.5."""

    counters: dict[str, int] = field(default_factory=dict)

    def inc(self, metric: str, labels: str = "", amount: int = 1) -> None:
        key = f"{metric}{{{labels}}}" if labels else metric
        self.counters[key] = self.counters.get(key, 0) + amount

    def get_sum(self, metric_prefix: str) -> int:
        return sum(
            v
            for k, v in self.counters.items()
            if k == metric_prefix or k.startswith(f"{metric_prefix}{{")
        )

    def render_prometheus(self) -> str:
        return "\n".join(f"{k} {v}" for k, v in sorted(self.counters.items()))


METRICS = MetricsRegistry()


@dataclass(frozen=True)
class AlertEvent:
    name: str
    severity: str
    detail: str


def evaluate_alerts(
    registry: MetricsRegistry, *, lease_expiry_threshold: int = 5
) -> list[AlertEvent]:
    """Evaluate architecture.md §7.5 alerts from live counters."""
    alerts: list[AlertEvent] = []
    canary_fails = registry.get_sum("appready_canary_failures_total")
    if canary_fails > 0:
        alerts.append(
            AlertEvent("canary_failure", "CRITICAL", f"Canary failure count={canary_fails}")
        )
    integrity_viols = registry.get_sum("appready_integrity_violations_total")
    if integrity_viols > 0:
        alerts.append(
            AlertEvent(
                "integrity_invariant_violation",
                "CRITICAL",
                f"Scan check-vs-rule integrity violation count={integrity_viols}",
            )
        )
    lease_expiries = registry.get_sum("appready_lease_expiries_total")
    if lease_expiries >= lease_expiry_threshold:
        alerts.append(
            AlertEvent(
                "lease_expiry_spike",
                "HIGH",
                f"Worker lease expiry count={lease_expiries} >= {lease_expiry_threshold}",
            )
        )
    stale_rules = registry.get_sum("appready_stale_rules_total")
    if stale_rules > 0:
        alerts.append(AlertEvent("stale_rule", "HIGH", f"Stale rules past SLA count={stale_rules}"))
    return alerts


class SlidingWindowRateLimiter:
    """In-memory per-key sliding-window rate limiter."""

    def __init__(self) -> None:
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def allow(self, key: str, *, limit: int, window_seconds: float = 60.0) -> bool:
        now = time.monotonic()
        q = self._hits[key]
        cutoff = now - window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        return True


RATE_LIMITER = SlidingWindowRateLimiter()


@dataclass(frozen=True)
class DeletionReceipt:
    receipt_id: uuid.UUID
    org_id: uuid.UUID
    deleted_at: datetime
    object_hashes: tuple[str, ...]
    db_rows_purged: int
    receipt_sha256: str


def create_deletion_receipt(
    *,
    org_id: uuid.UUID,
    object_hashes: list[str],
    db_rows_purged: int,
) -> DeletionReceipt:
    """Create a verifiable deletion receipt (FR-DAT-003)."""
    rid = uuid.uuid4()
    now = datetime.now(UTC)
    payload = json.dumps(
        {
            "receipt_id": str(rid),
            "org_id": str(org_id),
            "deleted_at": now.isoformat(),
            "object_hashes": sorted(object_hashes),
            "db_rows_purged": db_rows_purged,
        },
        sort_keys=True,
    ).encode()
    return DeletionReceipt(
        receipt_id=rid,
        org_id=org_id,
        deleted_at=now,
        object_hashes=tuple(object_hashes),
        db_rows_purged=db_rows_purged,
        receipt_sha256=hashlib.sha256(payload).hexdigest(),
    )


async def run_retention_sweep(
    session: AsyncSession,
    storage: ObjectDeleter | None = None,
    *,
    quarantine_bucket: str = "appready-quarantine",
    now: datetime | None = None,
) -> list[DeletionReceipt]:
    """Purge expired builds per org artifact_retention_days and emit verifiable DeletionReceipts."""
    current = now or datetime.now(UTC)
    orgs = (await session.execute(select(OrgSettings))).scalars().all()
    receipts: list[DeletionReceipt] = []
    for org in orgs:
        cutoff = current - timedelta(days=org.artifact_retention_days)
        expired = (
            (
                await session.execute(
                    select(Build).where(Build.org_id == org.org_id, Build.created_at < cutoff)
                )
            )
            .scalars()
            .all()
        )
        if not expired:
            continue
        hashes = [b.sha256 for b in expired]
        if storage is not None:
            for b in expired:
                storage.delete_object(quarantine_bucket, b.object_key)
        ids = [b.id for b in expired]
        await session.execute(delete(Build).where(Build.id.in_(ids)))
        receipt = create_deletion_receipt(
            org_id=org.org_id, object_hashes=hashes, db_rows_purged=len(ids)
        )
        METRICS.inc("appready_retention_purged_total", f'org_id="{org.org_id}"', amount=len(ids))
        receipts.append(receipt)
    return receipts
