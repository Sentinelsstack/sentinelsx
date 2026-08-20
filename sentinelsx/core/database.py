"""SQLAlchemy models and database bootstrap for SentinelsX.

Defines the tables ``users``, ``sessions``, ``audit_log``, ``targets``,
``scans``, ``vulnerabilities``, ``recipes`` and ``defensive_actions`` with the
relationships between them, plus helpers to create the schema and obtain
sessions.

The default database is a SQLite file under ``data/sentinelsx.db``. Because every
module in SentinelsX may persist data, keep all imports of these models inside
functions where possible to avoid import-time coupling.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    create_engine,
)
from sqlalchemy.orm import declarative_base, relationship, sessionmaker

from .utils import now_utc_iso, resource_path

#: SQLAlchemy declarative base for all SentinelsX models.
Base = declarative_base()

#: Engine bound lazily by :func:`init_db`; module-level singleton for the CLI.
_engine = None
SessionLocal: Optional[sessionmaker] = None


def _default_db_path() -> str:
    """Return the default SQLite database file path (``data/sentinelsx.db``)."""
    root = resource_path()
    db_dir = root / "data"
    db_dir.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{(db_dir / 'sentinelsx.db').as_posix()}"


def init_db(database_url: Optional[str] = None) -> None:
    """Create the engine, the tables (if missing) and a session factory.

    Safe to call multiple times. Uses ``data/sentinelsx.db`` unless *database_url*
    is provided (e.g. for tests using an in-memory database).

    Args:
        database_url: Optional SQLAlchemy database URL.
    """
    global _engine, SessionLocal
    url = database_url or _default_db_path()
    _engine = create_engine(url, future=True)
    Base.metadata.create_all(_engine)
    SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)


def get_session() -> Any:
    """Return a new database session.

    Raises:
        RuntimeError: If :func:`init_db` has not been called yet.
    """
    if SessionLocal is None:
        raise RuntimeError(
            "database not initialised: call core.database.init_db() first"
        )
    return SessionLocal()


def dispose_engine() -> None:
    """Close the current engine's connection pool.

    Mainly useful in tests so that SQLite files can be removed on Windows,
    where an open connection locks the file. Safe to call when uninitialised.
    """
    global _engine, SessionLocal
    if _engine is not None:
        _engine.dispose()
    _engine = None
    SessionLocal = None


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    """A SentinelsX user account."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(128), nullable=False)
    role = Column(String(16), nullable=False, default="viewer")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)

    sessions = relationship("Session", back_populates="user", cascade="all, delete-orphan")
    audit_logs = relationship("AuditLog", back_populates="user")
    targets = relationship("Target", back_populates="creator")


class Session(Base):
    """An issued session (JWT record kept for revocation/audit)."""

    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    token = Column(Text, nullable=False)
    created_at = Column(DateTime, nullable=False, default=_utcnow)
    expires_at = Column(DateTime, nullable=False)
    revoked = Column(Boolean, nullable=False, default=False)

    user = relationship("User", back_populates="sessions")


class AuditLog(Base):
    """A single signed audit entry (see :mod:`sentinelsx.core.logger`)."""

    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True)
    timestamp = Column(DateTime, nullable=False, default=_utcnow, index=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=True, index=True)
    action = Column(String(128), nullable=False, index=True)
    details = Column(Text, nullable=False, default="")
    ip = Column(String(45), nullable=False, default="0.0.0.0")
    hmac = Column(String(64), nullable=False, default="")

    user = relationship("User", back_populates="audit_logs")


class Target(Base):
    """A host that has been scanned or assessed."""

    __tablename__ = "targets"

    id = Column(Integer, primary_key=True)
    name = Column(String(128), nullable=False)
    host = Column(String(255), nullable=False, index=True)
    ip = Column(String(45), nullable=True)
    description = Column(Text, nullable=False, default="")
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)

    creator = relationship("User", back_populates="targets")
    scans = relationship("Scan", back_populates="target", cascade="all, delete-orphan")


class Scan(Base):
    """A network scan run by the native scanner."""

    __tablename__ = "scans"

    id = Column(Integer, primary_key=True)
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=True, index=True)
    scan_type = Column(String(32), nullable=False)
    options = Column(Text, nullable=False, default="{}")  # JSON
    status = Column(String(16), nullable=False, default="pending")
    started_at = Column(DateTime, nullable=False, default=_utcnow)
    finished_at = Column(DateTime, nullable=True)
    raw_result = Column(Text, nullable=False, default="")  # JSON
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)

    target = relationship("Target", back_populates="scans")
    vulnerabilities = relationship(
        "Vulnerability", back_populates="scan", cascade="all, delete-orphan"
    )


class Vulnerability(Base):
    """A finding produced by the defensive vulnerability assessment."""

    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True)
    scan_id = Column(Integer, ForeignKey("scans.id"), nullable=False, index=True)
    name = Column(String(256), nullable=False)
    severity = Column(String(16), nullable=False, default="info")
    cvss = Column(Float, nullable=True)
    description = Column(Text, nullable=False, default="")
    remediation = Column(Text, nullable=False, default="")
    discovered_at = Column(DateTime, nullable=False, default=_utcnow)

    scan = relationship("Scan", back_populates="vulnerabilities")


class Recipe(Base):
    """A saved data-transformation recipe (see data_ops)."""

    __tablename__ = "recipes"

    id = Column(Integer, primary_key=True)
    name = Column(String(128), unique=True, nullable=False)
    operations = Column(Text, nullable=False, default="[]")  # JSON list
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)


class DefensiveAction(Base):
    """A defensive/incident-response action recorded by the defensive module."""

    __tablename__ = "defensive_actions"

    id = Column(Integer, primary_key=True)
    action_type = Column(String(32), nullable=False)  # e.g. "containment", "incident"
    description = Column(Text, nullable=False, default="")
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=True)
    status = Column(String(16), nullable=False, default="open")
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)


def create_all() -> None:
    """Create all tables on the current engine (alias for readability)."""
    init_db()


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    init_db()
    print("tables:", ", ".join(sorted(Base.metadata.tables)))
    print("db path default:", _default_db_path())
    print("sample timestamp:", now_utc_iso())
