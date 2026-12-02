"""Round 10 integration tests: worker 429 backoff retry cap & alert webhook delivery."""

from __future__ import annotations

import json
import os
import threading
import uuid
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import delete, select, text

from appready_api.db.models import (
    Build,
    EngineHealth,
    JobQueue,
    Organization,
    Project,
    RulePack,
    Scan,
)
from appready_api.db.session import make_engine, make_session_factory
from appready_api.enums import ScanStatusEnum
from appready_api.observability import METRICS, AlertDispatcher, AlertEvent
from appready_worker.queue import PostgresJobQueue, compute_backoff_seconds
from appready_worker.runner import process_one_job


def _db_url() -> str:
    return os.environ.get(
        "APPREADY_TEST_PG_URL",
        "postgresql+asyncpg://appready_migrator:appready_migrator_dev@127.0.0.1:15432/appready_test",
    )


class _DummyAv:
    def scan_bytes(self, _raw: bytes) -> SimpleNamespace:
        return SimpleNamespace(clean=True)


class _DummyS3:
    def get_object(self, **_kw: object) -> dict[str, object]:
        class _Body:
            def read(self) -> bytes:
                return b"PK\x03\x04dummy"

        return {"Body": _Body()}


@pytest.mark.asyncio
async def test_worker_requeues_on_429_with_backoff_and_marks_failed_after_cap(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    eng = make_engine(_db_url())
    fac = make_session_factory(eng)
    now = datetime.now(UTC)
    oid = uuid.uuid4()
    pid = uuid.uuid4()
    bid = uuid.uuid4()
    sid = uuid.uuid4()
    jid = uuid.uuid4()
    rp_id: uuid.UUID | None = None

    monkeypatch.setenv("APPREADY_SANDBOX_URL", "http://sandbox.invalid:9100")
    monkeypatch.setenv("APPREADY_SANDBOX_TOKEN", "tok")
    monkeypatch.setattr(
        httpx,
        "post",
        lambda *a, **kw: httpx.Response(
            429, json={"code": "RESOURCE_LIMIT", "detail": "Sandbox concurrency limit (3) reached"}
        ),
    )

    try:
        async with fac() as s, s.begin():
            rp = (
                await s.execute(select(RulePack).where(RulePack.version == "2026.11.1"))
            ).scalar_one_or_none()
            if rp is None:
                rp = RulePack(
                    id=uuid.uuid4(),
                    version="2026.11.1",
                    released_at=now,
                    verified_at=now,
                    signature="s",
                    signed_by="t",
                )
                s.add(rp)
                await s.flush()
            rp_id = rp.id
            s.add(Organization(id=oid, name="Retry Org"))
            await s.flush()
            s.add(
                Project(
                    id=pid,
                    org_id=oid,
                    name="Retry Proj",
                    platforms=["ANDROID"],
                    framework="NATIVE",
                    category="Tools",
                )
            )
            await s.flush()
            s.add(
                Build(
                    id=bid,
                    org_id=oid,
                    project_id=pid,
                    platform="ANDROID",
                    artifact_type="APK",
                    object_key=f"{oid}/{pid}/{bid}/a.apk",
                    sha256="f" * 64,
                    size_bytes=12,
                    status="READY",
                )
            )
            await s.flush()
            s.add(
                Scan(
                    id=sid,
                    org_id=oid,
                    build_id=bid,
                    status="QUEUED",
                    rule_pack_id=rp_id,
                    engine_versions={},
                    canary_snapshot={},
                )
            )
            await s.flush()
            s.add(
                JobQueue(
                    id=jid,
                    org_id=oid,
                    job_type="scan",
                    payload={
                        "scan_id": str(sid),
                        "build_id": str(bid),
                        "object_key": f"{oid}/{pid}/{bid}/a.apk",
                        "platform": "ANDROID",
                        "artifact_type": "APK",
                    },
                    status="QUEUED",
                    attempts=0,
                    max_attempts=2,
                    created_at=now - timedelta(days=3650),
                )
            )

        queue = PostgresJobQueue(lease_seconds=60)
        # Attempt 1 -> 429 -> FAILED_RETRYABLE with backoff & capacity_retries=1 (attempts stays 0)
        ran1 = await process_one_job(fac, _DummyS3(), _DummyAv(), [], queue, "w-test")  # type: ignore[arg-type]
        assert ran1 is True
        async with fac() as s:
            row1 = (
                await s.execute(
                    text(
                        "SELECT status, attempts, error_code, lease_expires_at, payload "
                        "FROM job_queue WHERE id = :id"
                    ),
                    {"id": jid},
                )
            ).one()
            sc1 = (await s.execute(select(Scan).where(Scan.id == sid))).scalar_one()
        assert row1[0] == "FAILED_RETRYABLE"
        assert row1[1] == 0
        assert row1[2] == "RESOURCE_LIMIT"
        assert row1[3] is not None and row1[3] > now
        assert row1[4].get("_capacity_retries") == 1
        assert sc1.canary_snapshot.get("queue_note") == "Queued: high load"
        assert 0.75 <= compute_backoff_seconds(1, jitter=True) <= 1.25
        print(
            f"ATTEMPT_1 status={row1[0]} cap_retries={row1[4].get('_capacity_retries')} "
            f"attempts={row1[1]} error_code={row1[2]} "
            f"queue_note={sc1.canary_snapshot.get('queue_note')}"
        )

        # Backoff still active -> lease_next skips our job until backoff expires
        async with fac() as s:
            skipped = await queue.lease_next(s, worker_id="w-test", now=now, job_types=("scan",))
            assert skipped is None or skipped.id != jid
            await s.rollback()

        # Simulate remaining capacity retries up to cap=6 -> FAILED_FINAL + Scan FAILED
        for _ in range(5):
            async with fac() as s, s.begin():
                await s.execute(
                    text("UPDATE job_queue SET lease_expires_at = :past WHERE id = :id"),
                    {"id": jid, "past": now - timedelta(seconds=1)},
                )
            ran_n = await process_one_job(fac, _DummyS3(), _DummyAv(), [], queue, "w-test")  # type: ignore[arg-type]
            assert ran_n is True
        async with fac() as s:
            row2 = (
                await s.execute(
                    text(
                        "SELECT status, attempts, error_code, lease_expires_at, payload "
                        "FROM job_queue WHERE id = :id"
                    ),
                    {"id": jid},
                )
            ).one()
            sc2 = (await s.execute(select(Scan).where(Scan.id == sid))).scalar_one()
        assert row2[0] == "FAILED_FINAL"
        assert row2[4].get("_capacity_retries") == 6
        assert row2[2] == "RESOURCE_LIMIT"
        assert row2[3] is None
        assert sc2.status == ScanStatusEnum.FAILED.value
        print(
            f"ATTEMPT_6 status={row2[0]} cap_retries={row2[4].get('_capacity_retries')} "
            f"error_code={row2[2]} scan_status={sc2.status}"
        )
    finally:
        async with fac() as s, s.begin():
            await s.execute(delete(JobQueue).where(JobQueue.id == jid))
            await s.execute(delete(Scan).where(Scan.id == sid))
            await s.execute(delete(Build).where(Build.id == bid))
            await s.execute(delete(Project).where(Project.id == pid))
            await s.execute(delete(Organization).where(Organization.id == oid))
            await s.execute(delete(EngineHealth).where(EngineHealth.engine == "canary"))
        await eng.dispose()


def test_alert_delivery_webhook_dedup_resolve_and_receiver_down() -> None:
    METRICS.counters.clear()
    received: list[dict[str, object]] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            received.append(body)
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    srv = HTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    try:
        dispatcher = AlertDispatcher(
            webhook_url=f"http://127.0.0.1:{port}/alerts",
            email_to="oncall@appready.invalid",
        )
        alerts = [
            AlertEvent("canary_failure", "CRITICAL", "Canary failed"),
            AlertEvent("stale_rule", "HIGH", "1 stale rule"),
        ]
        res1 = dispatcher.dispatch(alerts)
        assert res1 == {
            "firing": ["canary_failure", "stale_rule"],
            "deduped": [],
            "resolved": [],
            "failed": [],
        }
        # Repeat dispatch -> deduped, no new HTTP POSTs
        res2 = dispatcher.dispatch(alerts)
        assert res2 == {
            "firing": [],
            "deduped": ["canary_failure", "stale_rule"],
            "resolved": [],
            "failed": [],
        }
        assert len(received) == 2

        # Clear canary_failure -> resolved event sent for canary_failure only
        res3 = dispatcher.dispatch([AlertEvent("stale_rule", "HIGH", "1 stale rule")])
        assert res3 == {
            "firing": [],
            "deduped": ["stale_rule"],
            "resolved": ["canary_failure"],
            "failed": [],
        }
        assert len(received) == 3
        assert received[2]["event"] == "resolved"
        assert received[2]["alert"] == "canary_failure"
        print("WEBHOOK_DELIVERED:", json.dumps(received))
    finally:
        srv.shutdown()
        srv.server_close()

    # Receiver down -> graceful failure handling (no exception, tracked in failed + metric)
    down_dispatcher = AlertDispatcher(webhook_url=f"http://127.0.0.1:{port}/alerts")
    res_down = down_dispatcher.dispatch(
        [AlertEvent("lease_expiry_spike", "HIGH", "Expired leases=5")]
    )
    assert res_down["failed"] == ["lease_expiry_spike"]
    assert res_down["firing"] == []
    assert METRICS.get_sum("appready_alert_delivery_failures_total") == 1
    print("WEBHOOK_DOWN_HANDLED:", json.dumps(res_down))
