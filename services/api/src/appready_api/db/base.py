"""SQLAlchemy declarative base and tenant RLS helper."""

from __future__ import annotations

from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    """Base class for all AppReady ORM models."""
