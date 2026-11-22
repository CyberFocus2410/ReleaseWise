"""Async SQLAlchemy session management with mandatory PostgreSQL RLS context (DEC-017)."""

from __future__ import annotations

import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy import text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)


def make_engine(database_url: str) -> AsyncEngine:
    """Create an async SQLAlchemy engine."""
    return create_async_engine(database_url, pool_pre_ping=True)


def make_session_factory(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Create an async session factory."""
    return async_sessionmaker(engine, expire_on_commit=False)


@asynccontextmanager
async def tenant_session(
    factory: async_sessionmaker[AsyncSession],
    org_id: uuid.UUID,
) -> AsyncIterator[AsyncSession]:
    """Yield a transaction-scoped session with `SET LOCAL app.org_id` bound."""
    async with factory() as session, session.begin():
        # Parameterised set_config avoids SQL string interpolation (rules.md B.3)
        await session.execute(
            text("SELECT set_config('app.org_id', :org_id, true)"),
            {"org_id": str(org_id)},
        )
        yield session
