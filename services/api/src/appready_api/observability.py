"""Observability metrics registry, §7.5 alerts, rate limiter, and retention receipts."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol

import httpx
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from appready_api.db.models import (
    Build,
    CheckResult,
    EngineHealth,
    JobQueue,
    OrgSettings,
    Rule,
    Scan,
)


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

    def remaining(self, key: str, *, limit: int, window_seconds: float = 60.0) -> int:
        now = time.monotonic()
        q = self._hits[key]
        cutoff = now - window_seconds
        while q and q[0] < cutoff:
            q.popleft()
        return max(0, limit - len(q))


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


def verify_deletion_receipt(receipt: DeletionReceipt) -> bool:
    """Recompute canonical SHA-256 and verify against receipt_sha256."""
    payload = json.dumps(
        {
            "receipt_id": str(receipt.receipt_id),
            "org_id": str(receipt.org_id),
            "deleted_at": receipt.deleted_at.isoformat(),
            "object_hashes": sorted(receipt.object_hashes),
            "db_rows_purged": receipt.db_rows_purged,
        },
        sort_keys=True,
    ).encode()
    expected = hashlib.sha256(payload).hexdigest()
    return hmac.compare_digest(expected, receipt.receipt_sha256)


async def evaluate_db_alerts(
    session: AsyncSession,
    *,
    now: datetime | None = None,
    stale_days: int = 30,
    lease_expiry_threshold: int = 5,
) -> list[AlertEvent]:
    """Evaluate architecture.md §7.5 alerts directly from persisted DB state."""
    current = now or datetime.now(UTC)
    alerts: list[AlertEvent] = []

    bad_canaries = (
        (await session.execute(select(EngineHealth).where(EngineHealth.status != "PASS")))
        .scalars()
        .all()
    )
    if bad_canaries:
        names = ",".join(c.engine for c in bad_canaries)
        alerts.append(AlertEvent("canary_failure", "CRITICAL", f"Failing engine canaries: {names}"))

    stale_cutoff = (current - timedelta(days=stale_days)).date()
    stale_count = (
        await session.execute(
            select(func.count(Rule.pk_id)).where(
                Rule.status == "ACTIVE",
                Rule.last_verified_at < stale_cutoff,
            )
        )
    ).scalar_one()
    if stale_count > 0:
        alerts.append(
            AlertEvent("stale_rule", "HIGH", f"Active stale rules past SLA={stale_count}")
        )

    expired_leases = (
        await session.execute(
            select(func.count(JobQueue.id)).where(
                JobQueue.status == "RUNNING",
                JobQueue.lease_expires_at < current,
            )
        )
    ).scalar_one()
    if expired_leases >= lease_expiry_threshold:
        alerts.append(
            AlertEvent(
                "lease_expiry_spike",
                "HIGH",
                f"Expired running leases={expired_leases} >= {lease_expiry_threshold}",
            )
        )

    complete_scans = (
        (await session.execute(select(Scan).where(Scan.status == "COMPLETE"))).scalars().all()
    )
    for sc in complete_scans:
        cnt = (
            await session.execute(
                select(func.count(CheckResult.id)).where(CheckResult.scan_id == sc.id)
            )
        ).scalar_one()
        if cnt == 0:
            alerts.append(
                AlertEvent(
                    "integrity_invariant_violation",
                    "CRITICAL",
                    f"COMPLETE scan {sc.id} has 0 check_results",
                )
            )
            break
    return alerts


async def run_scheduled_retention_job(
    session_factory: async_sessionmaker[AsyncSession],
    storage: ObjectDeleter | None = None,
    *,
    quarantine_bucket: str = "appready-quarantine",
    now: datetime | None = None,
) -> list[DeletionReceipt]:
    """Scheduled retention job entrypoint: runs sweep inside a DB transaction."""
    async with session_factory() as session, session.begin():
        return await run_retention_sweep(
            session, storage, quarantine_bucket=quarantine_bucket, now=now
        )


class AlertDispatcher:
    """Routes §7.5 alerts to a webhook/email target with dedup, resolve, and failure tracking."""

    def __init__(self, *, webhook_url: str | None = None, email_to: str | None = None) -> None:
        self.webhook_url = webhook_url
        self.email_to = email_to
        self.active_alerts: dict[str, AlertEvent] = {}

    def _post_event(self, payload: dict[str, Any]) -> bool:
        if not self.webhook_url:
            return True
        try:
            resp = httpx.post(self.webhook_url, json=payload, timeout=5.0)
            if 200 <= resp.status_code < 300:
                METRICS.inc("appready_alert_deliveries_total", f'event="{payload["event"]}"')
                return True
            METRICS.inc("appready_alert_delivery_failures_total")
            return False
        except httpx.HTTPError:
            METRICS.inc("appready_alert_delivery_failures_total")
            return False

    def dispatch(self, alerts: list[AlertEvent]) -> dict[str, Any]:
        current_by_name = {a.name: a for a in alerts}
        sent_firing: list[str] = []
        deduped: list[str] = []
        sent_resolved: list[str] = []
        failed: list[str] = []
        now_iso = datetime.now(UTC).isoformat()

        for name, alert in current_by_name.items():
            if name in self.active_alerts:
                deduped.append(name)
                continue
            payload = {
                "event": "firing",
                "alert": name,
                "severity": alert.severity,
                "detail": alert.detail,
                "email_to": self.email_to,
                "timestamp": now_iso,
            }
            if self._post_event(payload):
                self.active_alerts[name] = alert
                sent_firing.append(name)
            else:
                failed.append(name)

        for name in list(self.active_alerts):
            if name not in current_by_name:
                prev = self.active_alerts[name]
                payload = {
                    "event": "resolved",
                    "alert": name,
                    "severity": prev.severity,
                    "detail": f"Resolved: {prev.detail}",
                    "email_to": self.email_to,
                    "timestamp": now_iso,
                }
                if self._post_event(payload):
                    del self.active_alerts[name]
                    sent_resolved.append(name)
                else:
                    failed.append(name)

        return {
            "firing": sent_firing,
            "deduped": deduped,
            "resolved": sent_resolved,
            "failed": failed,
        }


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
