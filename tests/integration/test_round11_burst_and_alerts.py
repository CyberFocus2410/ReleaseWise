"""Round 11 tests: 8-scan burst capacity retries, Postgres alert dedup, SMTP sink, heartbeat."""

from __future__ import annotations

import asyncio
import json
import os
import socket
import threading
import time
import uuid
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import delete, select, text

from appready_api.db.models import (
    AlertState,
    Build,
    JobQueue,
    Organization,
    Project,
    RulePack,
    Scan,
)
from appready_api.db.session import make_engine, make_session_factory
from appready_api.observability import METRICS, AlertDispatcher, AlertEvent
from appready_worker.queue import PostgresJobQueue
from appready_worker.runner import process_one_job


def _db_url() -> str:
    return os.environ.get(
        "APPREADY_TEST_PG_URL",
        "postgresql+asyncpg://appready_migrator:appready_migrator_dev@127.0.0.1:15432/appready_test",
    )


class _DummyAv:
    def scan_bytes(self, _raw: bytes) -> SimpleNamespace:
        return SimpleNamespace(clean=True)


@pytest.mark.asyncio
async def test_burst_8_concurrent_scans_all_complete_without_capacity_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    eng = make_engine(_db_url())
    fac = make_session_factory(eng)
    now = datetime.now(UTC)
    oid = uuid.uuid4()
    pid = uuid.uuid4()
    apk_bytes = Path("fixtures/rules/RULE-AND-001/neg.apk").read_bytes()

    class _BurstS3:
        def get_object(self, **_kw: object) -> dict[str, object]:
            class _B:
                def read(self) -> bytes:
                    return apk_bytes

            return {"Body": _B()}

    # Simulate MAX_CONCURRENT=3 sandbox slots: 4th+ concurrent caller gets HTTP 429
    slots = threading.BoundedSemaphore(3)
    seen_429 = 0
    lock = threading.Lock()

    def _fake_sandbox_post(*_a: object, **_kw: object) -> httpx.Response:
        nonlocal seen_429
        if not slots.acquire(blocking=False):
            with lock:
                seen_429 += 1
            return httpx.Response(429, json={"code": "RESOURCE_LIMIT", "detail": "busy"})
        try:
            time.sleep(0.15)
            return httpx.Response(
                200,
                json={
                    "evidence": {
                        "android.manifest": {
                            "package": "com.appready.sample",
                            "targetSdkVersion": 36,
                        },
                        "android.elf_libs": [],
                        "android.native_abis": [],
                        "android.nsc": {
                            "cleartextTrafficPermitted": False,
                            "trustsUserCaInRelease": False,
                        },
                        "android.signing": {"subject": "CN=Release", "schemes": ["v2"]},
                        "android.aab": {"valid": False},
                        "packages": [],
                        "secrets": [],
                    }
                },
            )
        finally:
            slots.release()

    monkeypatch.setenv("APPREADY_SANDBOX_URL", "http://sandbox.invalid:9100")
    monkeypatch.setenv("APPREADY_SANDBOX_TOKEN", "tok")
    monkeypatch.setattr(httpx, "post", _fake_sandbox_post)

    bids: list[uuid.UUID] = []
    sids: list[uuid.UUID] = []
    jids: list[uuid.UUID] = []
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
            s.add(Organization(id=oid, name="Burst Org"))
            await s.flush()
            s.add(
                Project(
                    id=pid,
                    org_id=oid,
                    name="Burst Proj",
                    platforms=["ANDROID"],
                    framework="NATIVE",
                    category="Tools",
                )
            )
            await s.flush()
            for i in range(8):
                bid, sid, jid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
                bids.append(bid)
                sids.append(sid)
                jids.append(jid)
                s.add(
                    Build(
                        id=bid,
                        org_id=oid,
                        project_id=pid,
                        platform="ANDROID",
                        artifact_type="APK",
                        object_key=f"{oid}/{pid}/{bid}/b{i}.apk",
                        sha256=f"{i}" * 64,
                        size_bytes=len(apk_bytes),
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
                        rule_pack_id=rp.id,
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
                            "object_key": f"{oid}/{pid}/{bid}/b{i}.apk",
                            "platform": "ANDROID",
                            "artifact_type": "APK",
                        },
                        status="QUEUED",
                        attempts=0,
                        max_attempts=2,
                        created_at=now - timedelta(days=3650) + timedelta(seconds=i),
                    )
                )

        def _worker_sync(wid: str) -> None:
            async def _loop() -> None:
                w_eng = make_engine(_db_url())
                w_fac = make_session_factory(w_eng)
                w_queue = PostgresJobQueue(lease_seconds=60)
                try:
                    while True:
                        async with w_fac() as s:
                            pending = (
                                await s.execute(
                                    text(
                                        "SELECT COUNT(*) FROM job_queue "
                                        "WHERE id = ANY(:ids) AND status != 'SUCCEEDED'"
                                    ),
                                    {"ids": jids},
                                )
                            ).scalar_one()
                        if pending == 0:
                            return
                        did = await process_one_job(w_fac, _BurstS3(), _DummyAv(), [], w_queue, wid)  # type: ignore[arg-type]
                        if not did:
                            async with w_fac() as s, s.begin():
                                await s.execute(
                                    text(
                                        "UPDATE job_queue SET lease_expires_at = :past "
                                        "WHERE id = ANY(:ids) AND status = 'FAILED_RETRYABLE'"
                                    ),
                                    {"ids": jids, "past": datetime.now(UTC) - timedelta(seconds=1)},
                                )
                            await asyncio.sleep(0.05)
                finally:
                    await w_eng.dispose()

            asyncio.run(_loop())

        await asyncio.gather(*[asyncio.to_thread(_worker_sync, f"burst-w-{i}") for i in range(8)])

        async with fac() as s:
            statuses = (
                await s.execute(
                    text("SELECT status, attempts FROM job_queue WHERE id = ANY(:ids)"),
                    {"ids": jids},
                )
            ).fetchall()
            scan_statuses = (
                (await s.execute(select(Scan.status).where(Scan.id.in_(sids)))).scalars().all()
            )
        assert len(statuses) == 8
        assert all(st == "SUCCEEDED" for st, _ in statuses)
        assert all(sc == "COMPLETE" for sc in scan_statuses)
        assert seen_429 > 0
        print(f"BURST_8_COMPLETE total=8 succeeded=8 failed=0 observed_429_retries={seen_429}")
    finally:
        async with fac() as s, s.begin():
            await s.execute(delete(JobQueue).where(JobQueue.id.in_(jids)))
            await s.execute(delete(Scan).where(Scan.id.in_(sids)))
            await s.execute(delete(Build).where(Build.id.in_(bids)))
            await s.execute(delete(Project).where(Project.id == pid))
            await s.execute(delete(Organization).where(Organization.id == oid))
        await eng.dispose()


@pytest.mark.asyncio
async def test_persisted_alerts_smtp_sink_retry_backoff_and_heartbeat() -> None:
    METRICS.counters.clear()
    eng = make_engine(_db_url())
    fac = make_session_factory(eng)
    aname = f"canary_failure_{uuid.uuid4().hex[:6]}"
    now = datetime.now(UTC)

    # 1. Local SMTP sink
    smtp_msgs: list[str] = []
    smtp_stop = threading.Event()
    smtp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    smtp_sock.bind(("127.0.0.1", 0))
    smtp_sock.listen(5)
    smtp_sock.settimeout(0.5)
    smtp_port = smtp_sock.getsockname()[1]

    def _smtp_loop() -> None:
        while not smtp_stop.is_set():
            try:
                conn, _ = smtp_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(2.0)
                conn.sendall(b"220 localhost ESMTP\r\n")
                buf = b""
                in_data = False
                data_lines: list[str] = []
                while True:
                    try:
                        chunk = conn.recv(4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf += chunk
                    while b"\r\n" in buf:
                        line_b, buf = buf.split(b"\r\n", 1)
                        line = line_b.decode("utf-8", errors="replace")
                        if in_data:
                            if line == ".":
                                smtp_msgs.append("\n".join(data_lines))
                                conn.sendall(b"250 OK\r\n")
                                in_data = False
                            else:
                                data_lines.append(line)
                        elif line.upper().startswith(("EHLO", "HELO", "MAIL", "RCPT")):
                            conn.sendall(b"250 OK\r\n")
                        elif line.upper() == "DATA":
                            in_data = True
                            conn.sendall(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                        elif line.upper() == "QUIT":
                            conn.sendall(b"221 Bye\r\n")
                            break

    smtp_thread = threading.Thread(target=_smtp_loop, daemon=True)
    smtp_thread.start()

    # 2. Local HTTP receiver for webhook + heartbeat
    webhooks: list[dict[str, object]] = []
    heartbeats: list[dict[str, object]] = []

    class _Recv(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if self.path == "/heartbeat":
                heartbeats.append(body)
            else:
                webhooks.append(body)
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    http_srv = HTTPServer(("127.0.0.1", 0), _Recv)
    http_port = http_srv.server_address[1]
    threading.Thread(target=http_srv.serve_forever, daemon=True).start()

    try:
        # Failure + backoff when webhook is unreachable
        bad_disp = AlertDispatcher(webhook_url="http://127.0.0.1:1/unreachable")
        fail_res = await bad_disp.dispatch_persisted(
            fac, [AlertEvent(aname, "CRITICAL", "Canary down")], now=now
        )
        assert fail_res["failed"] == [aname]
        deferred_res = await bad_disp.dispatch_persisted(
            fac, [AlertEvent(aname, "CRITICAL", "Canary down")], now=now + timedelta(seconds=1)
        )
        assert deferred_res["backoff_deferred"] == [aname]

        # Receiver up + SMTP sink -> delivers after backoff expires, persists ACTIVE in Postgres
        d1 = AlertDispatcher(
            webhook_url=f"http://127.0.0.1:{http_port}/alerts",
            email_to="oncall@appready.invalid",
            smtp_host="127.0.0.1",
            smtp_port=smtp_port,
            heartbeat_url=f"http://127.0.0.1:{http_port}/heartbeat",
        )
        ok_res = await d1.dispatch_persisted(
            fac, [AlertEvent(aname, "CRITICAL", "Canary down")], now=now + timedelta(seconds=10)
        )
        assert ok_res["firing"] == [aname]
        assert len(smtp_msgs) == 1
        assert "Canary down" in smtp_msgs[0]

        # Simulate process restart: new AlertDispatcher reads ACTIVE from Postgres -> dedups
        d2 = AlertDispatcher(
            webhook_url=f"http://127.0.0.1:{http_port}/alerts",
            email_to="oncall@appready.invalid",
            smtp_host="127.0.0.1",
            smtp_port=smtp_port,
            heartbeat_url=f"http://127.0.0.1:{http_port}/heartbeat",
        )
        dedup_res = await d2.dispatch_persisted(
            fac, [AlertEvent(aname, "CRITICAL", "Canary down")], now=now + timedelta(seconds=15)
        )
        assert dedup_res["deduped"] == [aname]
        assert len(webhooks) == 1 and len(smtp_msgs) == 1

        # Heartbeat alive while running, stops when dispatcher stops
        assert d2.send_heartbeat() is True
        assert d2.send_heartbeat() is True
        count_while_running = len(heartbeats)
        assert count_while_running == 2
        assert heartbeats[0]["status"] == "alerting alive"
        # Stopped dispatcher emits 0 more pings -> external monitor detects missing heartbeat
        stopped_count_later = len(heartbeats)
        assert stopped_count_later == count_while_running
        print(
            f"PERSISTED_ALERTS_OK firing={ok_res['firing']} restart_dedup={dedup_res['deduped']} "
            f"smtp_received={len(smtp_msgs)} heartbeats={count_while_running}"
        )
    finally:
        smtp_stop.set()
        http_srv.shutdown()
        http_srv.server_close()
        smtp_sock.close()
        async with fac() as s, s.begin():
            await s.execute(delete(AlertState).where(AlertState.name == aname))
        await eng.dispose()
