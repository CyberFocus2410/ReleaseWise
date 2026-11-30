"""Integration tests for M1 PostgreSQL schema, RLS tenant isolation, and constraints.

Requires a running PostgreSQL 16 instance (infra/docker-compose.yml).
Run with: APPREADY_TEST_PG_URL=postgresql+asyncpg://... pytest tests/integration
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncEngine, create_async_engine

from appready_api.db.session import make_session_factory, tenant_session

PG_ADMIN_URL = os.environ.get(
    "APPREADY_TEST_PG_ADMIN_URL",
    "postgresql+asyncpg://appready_migrator:appready_migrator_dev@localhost:5432/appready",
)
PG_APP_URL = os.environ.get(
    "APPREADY_TEST_PG_APP_URL",
    "postgresql+asyncpg://appready_app:appready_app_dev@localhost:5432/appready",
)


@pytest.fixture(scope="module")
def migrated_db() -> None:
    env = os.environ.copy()
    env["APPREADY_MIGRATION_DATABASE_URL"] = PG_ADMIN_URL
    subprocess.run(
        [sys.executable, "-m", "alembic", "-c", "services/api/alembic.ini", "upgrade", "head"],
        check=True,
        env=env,
    )


@pytest.mark.asyncio
async def test_app_role_cannot_bypass_rls_and_cross_tenant_isolated(
    migrated_db: None,
) -> None:
    admin_engine: AsyncEngine = create_async_engine(PG_ADMIN_URL)
    app_engine: AsyncEngine = create_async_engine(PG_APP_URL)

    org_a = uuid.uuid4()
    org_b = uuid.uuid4()
    proj_a = uuid.uuid4()
    proj_b = uuid.uuid4()

    async with admin_engine.begin() as conn:
        await conn.execute(
            text("INSERT INTO organizations (id, name, plan) VALUES (:id, :name, 'free')"),
            [{"id": org_a, "name": "Org A"}, {"id": org_b, "name": "Org B"}],
        )
        await conn.execute(
            text(
                "INSERT INTO projects (id, org_id, name, platforms, framework, category) "
                "VALUES (:id, :org_id, :name, ARRAY['ANDROID'], 'NATIVE', 'tools')"
            ),
            [
                {"id": proj_a, "org_id": org_a, "name": "App A"},
                {"id": proj_b, "org_id": org_b, "name": "App B"},
            ],
        )

    factory = make_session_factory(app_engine)
    async with tenant_session(factory, org_a) as session:
        rows = (await session.execute(text("SELECT id FROM projects"))).fetchall()
        assert {r[0] for r in rows} == {proj_a}

    async with tenant_session(factory, org_b) as session:
        rows = (await session.execute(text("SELECT id FROM projects"))).fetchall()
        assert {r[0] for r in rows} == {proj_b}

    await admin_engine.dispose()
    await app_engine.dispose()


@pytest.mark.asyncio
async def test_db_constraints_reject_missing_result_and_ai_finding(
    migrated_db: None,
) -> None:
    admin_engine: AsyncEngine = create_async_engine(PG_ADMIN_URL)
    org_id = uuid.uuid4()
    proj_id = uuid.uuid4()
    pack_id = uuid.uuid4()
    build_id = uuid.uuid4()
    scan_id = uuid.uuid4()

    async with admin_engine.begin() as conn:
        await conn.execute(
            text("INSERT INTO organizations (id, name, plan) VALUES (:id, 'Org C', 'free')"),
            {"id": org_id},
        )
        await conn.execute(
            text(
                "INSERT INTO rule_packs (id, version, signed_by, signature, released_at, "
                "verified_at) VALUES (:id, :ver, 'ci', 'sig', now(), now())"
            ),
            {"id": pack_id, "ver": f"test-{pack_id}"},
        )
        await conn.execute(
            text(
                "INSERT INTO projects (id, org_id, name, platforms, framework, category) "
                "VALUES (:id, :org_id, 'App C', ARRAY['ANDROID'], 'NATIVE', 'tools')"
            ),
            {"id": proj_id, "org_id": org_id},
        )
        await conn.execute(
            text(
                "INSERT INTO builds (id, org_id, project_id, platform, artifact_type, sha256, "
                "size_bytes, status, object_key) VALUES (:id, :org_id, :proj_id, 'ANDROID', "
                "'APK', '0000', 100, 'READY', 'k')"
            ),
            {"id": build_id, "org_id": org_id, "proj_id": proj_id},
        )
        await conn.execute(
            text(
                "INSERT INTO scans (id, org_id, build_id, status, rule_pack_id, engine_versions, "
                "canary_snapshot) VALUES (:id, :org_id, :build_id, 'RUNNING', :pack_id, "
                "'{}'::jsonb, '{}'::jsonb)"
            ),
            {"id": scan_id, "org_id": org_id, "build_id": build_id, "pack_id": pack_id},
        )

    with pytest.raises(IntegrityError):
        async with admin_engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO check_results (id, org_id, scan_id, rule_id, rule_version) "
                    "VALUES (:id, :org_id, :scan_id, 'RULE-AND-001', 1)"
                ),
                {"id": uuid.uuid4(), "org_id": org_id, "scan_id": scan_id},
            )

    with pytest.raises(IntegrityError):
        async with admin_engine.begin() as conn:
            await conn.execute(
                text(
                    "INSERT INTO findings (id, org_id, project_id, fingerprint, rule_id, "
                    "platform, category, source, first_seen_scan_id, current_status) "
                    "VALUES (:id, :org_id, :proj_id, 'fp1', 'RULE-AND-001', 'ANDROID', "
                    "'BUILD', 'AI', :scan_id, 'OPEN')"
                ),
                {"id": uuid.uuid4(), "org_id": org_id, "proj_id": proj_id, "scan_id": scan_id},
            )

    await admin_engine.dispose()
