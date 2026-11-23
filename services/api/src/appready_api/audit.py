"""Append-only audit log writer (FR-OPS-004, rules.md B.4)."""

from __future__ import annotations

import hashlib
import uuid
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from appready_api.db.models import AuditEvent


def hash_ip(ip_address: str | None) -> str | None:
    """Hash client IP for privacy-preserving audit logs."""
    if not ip_address:
        return None
    return hashlib.sha256(ip_address.encode("utf-8")).hexdigest()


async def record_audit_event(
    session: AsyncSession,
    *,
    org_id: uuid.UUID,
    actor_id: uuid.UUID | None,
    action: str,
    target: str,
    ip_address: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> AuditEvent:
    """Persist an append-only audit event inside the current tenant transaction."""
    event = AuditEvent(
        id=uuid.uuid4(),
        org_id=org_id,
        actor_id=actor_id,
        action=action,
        target=target,
        ip_hash=hash_ip(ip_address),
        event_metadata=metadata or {},
    )
    session.add(event)
    await session.flush()
    return event
