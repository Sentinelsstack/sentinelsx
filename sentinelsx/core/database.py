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

import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, cast

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    Text,
    create_engine,
    inspect,
)
from sqlalchemy import (
    text as sqlalchemy_text,
)
from sqlalchemy.orm import DeclarativeBase, relationship, sessionmaker

from .utils import data_path, now_utc_iso


#: SQLAlchemy declarative base for all SentinelsX models.
class Base(DeclarativeBase):
    pass


#: Engine bound lazily by :func:`init_db`; module-level singleton for the CLI.
_engine = None
SessionLocal: sessionmaker | None = None


def _default_db_path() -> str:
    """Return the default SQLite database file path (``data/sentinelsx.db``).

    The database lives in the *writable* runtime directory (next to the
    executable for a frozen build, otherwise the project root) so it survives
    restarts and can be redirected with ``SENTINELSX_DATA_DIR``.
    """
    db_path = data_path("data", "sentinelsx.db")
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return f"sqlite:///{db_path.as_posix()}"


def init_db(database_url: str | None = None) -> None:
    """Create the engine, the tables (if missing) and a session factory.

    Safe to call multiple times. Uses ``data/sentinelsx.db`` unless *database_url*
    is provided (e.g. for tests using an in-memory database). Existing databases
    are upgraded in-place by running any pending schema migrations.

    Args:
        database_url: Optional SQLAlchemy database URL.
    """
    global _engine, SessionLocal
    url = database_url or _default_db_path()
    _engine = create_engine(url, future=True)
    Base.metadata.create_all(_engine)
    _apply_migrations(_engine)
    SessionLocal = sessionmaker(bind=_engine, expire_on_commit=False)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


#: Allowed shape for identifiers interpolated into DDL (defence in depth:
#: column names come from static migration maps, never from user input).
_IDENTIFIER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")


def _safe_identifier(name: str) -> str:
    """Validate a SQL identifier used in DDL (raises ``ValueError``).

    SQLite cannot bind identifiers as parameters, so migrations quote them.
    Restricting the shape to ``[A-Za-z_][A-Za-z0-9_]*`` guarantees that no
    injection is possible even if a future migration map is ever populated
    from a less trusted source.
    """
    if not _IDENTIFIER_RE.match(name):
        raise ValueError(f"unsafe SQL identifier: {name!r}")
    return name


#: Current schema version. Bump when appending to :data:`_MIGRATIONS`.
SCHEMA_VERSION = 9

#: Migrations keyed by the schema version they upgrade *from*. Each callable
#: receives a :class:`sqlalchemy.engine.Connection` inside an open transaction.
_MIGRATIONS: dict[int, Any] = {}


class SchemaVersion(Base):
    """Single-row table recording the applied schema version."""

    __tablename__ = "schema_version"

    id = Column(Integer, primary_key=True, default=1)
    version = Column(Integer, nullable=False)
    applied_at = Column(DateTime, nullable=False, default=_utcnow)


def _migration_v1_v2(conn: Any) -> None:
    """v1 -> v2: hash plaintext session tokens at rest (SHA-256)."""
    import hashlib

    rows = conn.execute(sqlalchemy_text("SELECT id, token FROM sessions")).fetchall()
    for row_id, token in rows:
        if token and not re.fullmatch(r"[0-9a-f]{64}", str(token)):
            digest = hashlib.sha256(str(token).encode("utf-8")).hexdigest()
            conn.execute(
                sqlalchemy_text("UPDATE sessions SET token = :t WHERE id = :i"),
                {"t": digest, "i": row_id},
            )


_MIGRATIONS[1] = _migration_v1_v2


def _migration_v2_v3(conn: Any) -> None:
    """v2 -> v3: findings.run_id (the persisted scan run that produced it)."""
    from sqlalchemy import inspect as _sql_inspect

    inspector = _sql_inspect(conn)
    if not inspector.has_table("findings"):
        return  # fresh table created by create_all already has the column
    columns = {c["name"] for c in inspector.get_columns("findings")}
    if "run_id" not in columns:
        conn.execute(
            sqlalchemy_text("ALTER TABLE findings ADD COLUMN run_id INTEGER")
        )


_MIGRATIONS[2] = _migration_v2_v3


def _migration_v3_v4(conn: Any) -> None:
    """v3 -> v4: engagement model on findings (real CVSS, status, tags, ...).

    Adds the columns the findings spine needs for triage: a CVSS vector and
    its source, the detector confidence, the workflow status, tags, CWE and
    references, first/last seen plus the occurrence counter, and an assignee.
    """
    from sqlalchemy import inspect as _sql_inspect

    inspector = _sql_inspect(conn)
    if not inspector.has_table("findings"):
        return  # fresh table created by create_all already has the columns
    existing = {c["name"] for c in inspector.get_columns("findings")}
    legacy_rows = "cvss_source" not in existing
    new_columns = {
        "cvss_vector": "VARCHAR(128)",
        "cvss_source": "VARCHAR(16) DEFAULT 'none'",
        "confidence": "VARCHAR(16) DEFAULT ''",
        "status": "VARCHAR(16) DEFAULT 'new'",
        "tags": "TEXT DEFAULT ''",
        "cwe": "TEXT DEFAULT ''",
        "references": "TEXT DEFAULT ''",
        "first_seen_at": "DATETIME",
        "last_seen_at": "DATETIME",
        "occurrence_count": "INTEGER DEFAULT 1",
        "assignee": "VARCHAR(64)",
    }
    for name, ddl in new_columns.items():
        if name in existing:
            continue
        # ``references`` is a SQL keyword: quote the identifier explicitly.
        # The name is validated (DDL identifiers cannot be bound).
        column = _safe_identifier(name)
        conn.execute(
            sqlalchemy_text(f'ALTER TABLE findings ADD COLUMN "{column}" {ddl}')
        )
    # existing rows inherit the discovery timestamp as their first sighting
    conn.execute(
        sqlalchemy_text(
            "UPDATE findings SET first_seen_at = discovered_at "
            "WHERE first_seen_at IS NULL"
        )
    )
    conn.execute(
        sqlalchemy_text(
            "UPDATE findings SET last_seen_at = discovered_at "
            "WHERE last_seen_at IS NULL"
        )
    )
    if legacy_rows:
        # Pre-v4 scores were fabricated from the severity (a missing header
        # scored 8.2).  They are not measurements: clear them so no report
        # presents an invented score.  New findings carry a real vector.
        conn.execute(sqlalchemy_text("UPDATE findings SET cvss = NULL"))


_MIGRATIONS[3] = _migration_v3_v4


def _migration_v4_v5(conn: Any) -> None:
    """Add composite indexes for triage, diffing, reports and the API.

    ``findings`` grows by one row per issue per run, so the filters the CLI and
    the console apply (target+module+status, fingerprint ordered by time,
    severity+status) deserve covering indexes. ``IF NOT EXISTS`` keeps the
    migration idempotent and harmless on a freshly created schema, where
    ``create_all`` already produced them.
    """
    conn.execute(
        sqlalchemy_text(
            "CREATE INDEX IF NOT EXISTS ix_findings_target_module_status "
            "ON findings (target, module, status)"
        )
    )
    conn.execute(
        sqlalchemy_text(
            "CREATE INDEX IF NOT EXISTS ix_findings_fingerprint_seen "
            "ON findings (fingerprint, discovered_at)"
        )
    )
    conn.execute(
        sqlalchemy_text(
            "CREATE INDEX IF NOT EXISTS ix_findings_severity_status "
            "ON findings (severity, status)"
        )
    )


_MIGRATIONS[4] = _migration_v4_v5


def _migration_v5_v6(conn: Any) -> None:
    """v5 -> v6: API tokens for headless automation.

    ``create_all`` already creates missing tables before migrations run, so
    ``checkfirst`` makes this upgrade a no-op on fresh databases and on
    databases where the table already exists.
    """
    cast(Table, ApiToken.__table__).create(bind=conn, checkfirst=True)


_MIGRATIONS[5] = _migration_v5_v6


def _migration_v6_v7(conn: Any) -> None:
    """v6 -> v7: turn ``scans`` into the generic run ledger.

    Adds ``module`` (producer), ``target`` (denormalised target label) and
    ``error`` (failed runs), backfills the target label from the legacy
    ``targets`` relation, and indexes the filters used by the runs API.
    Guarded column-by-column because ``create_all`` already produced the
    final schema on fresh databases.
    """
    inspector = inspect(conn)
    columns = {col["name"] for col in inspector.get_columns("scans")}
    if "module" not in columns:
        conn.execute(
            sqlalchemy_text(
                "ALTER TABLE scans ADD COLUMN module VARCHAR(32) "
                "NOT NULL DEFAULT 'scan'"
            )
        )
    if "target" not in columns:
        conn.execute(
            sqlalchemy_text(
                "ALTER TABLE scans ADD COLUMN target VARCHAR(255) "
                "NOT NULL DEFAULT ''"
            )
        )
    if "error" not in columns:
        conn.execute(
            sqlalchemy_text(
                "ALTER TABLE scans ADD COLUMN error TEXT NOT NULL DEFAULT ''"
            )
        )
    conn.execute(
        sqlalchemy_text(
            "CREATE INDEX IF NOT EXISTS ix_scans_module_started "
            "ON scans (module, started_at)"
        )
    )
    conn.execute(
        sqlalchemy_text(
            "CREATE INDEX IF NOT EXISTS ix_scans_target ON scans (target)"
        )
    )
    conn.execute(
        sqlalchemy_text(
            "UPDATE scans SET target = COALESCE("
            "(SELECT host FROM targets WHERE targets.id = scans.target_id), ''"
            ") WHERE target = ''"
        )
    )


_MIGRATIONS[6] = _migration_v6_v7


def _migration_v7_v8(conn: Any) -> None:
    """v7 -> v8: persisted workflow schedules.

    Schedules used to live only in the process memory of an APScheduler
    instance, so they disappeared on restart.  ``create_all`` creates the
    table on fresh databases; ``checkfirst`` makes the upgrade idempotent.
    """
    cast(Table, WorkflowSchedule.__table__).create(bind=conn, checkfirst=True)


_MIGRATIONS[7] = _migration_v7_v8


def _migration_v8_v9(conn: Any) -> None:
    """v8 -> v9: target/inventory metadata on the ``targets`` table.

    Network scans have always created target rows; this upgrade makes them a
    first-class inventory with tags, criticality, lifecycle status, an owner
    and an update timestamp.  ``create_all`` already produced the final schema
    on fresh databases, so every column is guarded individually.
    """
    inspector = inspect(conn)
    if not inspector.has_table("targets"):
        return
    existing = {col["name"] for col in inspector.get_columns("targets")}
    new_columns = {
        "tags": "TEXT NOT NULL DEFAULT ''",
        "criticality": "VARCHAR(16) NOT NULL DEFAULT 'info'",
        "status": "VARCHAR(16) NOT NULL DEFAULT 'active'",
        "owner": "VARCHAR(64)",
        "updated_at": "DATETIME",
    }
    for name, ddl in new_columns.items():
        if name in existing:
            continue
        column = _safe_identifier(name)
        conn.execute(
            sqlalchemy_text(f'ALTER TABLE targets ADD COLUMN "{column}" {ddl}')
        )
    conn.execute(
        sqlalchemy_text(
            "UPDATE targets SET updated_at = created_at WHERE updated_at IS NULL"
        )
    )


_MIGRATIONS[8] = _migration_v8_v9


def _apply_migrations(engine: Any) -> None:
    """Bring an existing database up to :data:`SCHEMA_VERSION`.

    Fresh databases are stamped with the current version directly; databases
    created before version tracking have their version inferred from which
    tables exist.
    """
    inspector = inspect(engine)
    if not inspector.has_table("schema_version"):
        return  # fresh database - create_all already produced the final schema
    with engine.begin() as conn:
        row = conn.execute(
            sqlalchemy_text("SELECT version FROM schema_version WHERE id = 1")
        ).first()
        if row is None:
            stored = 1 if inspector.has_table("sessions") else SCHEMA_VERSION
            conn.execute(
                sqlalchemy_text(
                    "INSERT INTO schema_version (id, version, applied_at) "
                    "VALUES (1, :v, :t)"
                ),
                {"v": stored, "t": _utcnow()},
            )
        else:
            stored = int(row[0])
        while stored < SCHEMA_VERSION:
            migration = _MIGRATIONS.get(stored)
            if migration is None:
                raise RuntimeError(
                    f"no migration from schema version {stored} "
                    f"(current target {SCHEMA_VERSION})"
                )
            migration(conn)
            stored += 1
            conn.execute(
                sqlalchemy_text("UPDATE schema_version SET version = :v WHERE id = 1"),
                {"v": stored},
            )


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


def vacuum() -> None:
    """Reclaim file space after bulk deletes (SQLite ``VACUUM``).

    Autocommit is required because SQLite refuses to vacuum inside a
    transaction; callers should treat errors as non-fatal.
    """
    if _engine is None:
        init_db()
    engine = _engine
    assert engine is not None
    with engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
        conn.exec_driver_sql("VACUUM")


def database_size_bytes() -> int:
    """Return the size of the current SQLite file, or 0 when unknown.

    In-memory databases (tests) have no file to measure.  Missing files are
    reported as 0 rather than raising so storage reporting stays best-effort.
    """
    if _engine is None:
        return 0
    name = _engine.url.database
    if not name or name == ":memory:":
        return 0
    try:
        return int(Path(name).stat().st_size)
    except OSError:
        return 0


def current_database_file() -> Path | None:
    """Return the file backing the current engine (``None`` when there is none).

    The engine may be bound to a different file than the default location
    (``init_db(url)``), so callers that need to fingerprint the live database
    must ask the engine - guessing the default path would watch the wrong
    file.  In-memory databases have no file and return ``None``.
    """
    if _engine is None:
        return None
    name = _engine.url.database
    if not name or name == ":memory:":
        return None
    return Path(name)


class User(Base):
    """A SentinelsX user account."""

    __tablename__ = "users"

    id = Column(Integer, primary_key=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    password_hash = Column(String(128), nullable=False)
    role = Column(String(16), nullable=False, default="viewer")
    is_active = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)

    sessions = relationship(
        "Session", back_populates="user", cascade="all, delete-orphan"
    )
    api_tokens = relationship(
        "ApiToken", back_populates="user", cascade="all, delete-orphan"
    )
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


class ApiToken(Base):
    """A scoped API token for headless clients (digest only, never plaintext)."""

    __tablename__ = "api_tokens"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id"), nullable=False, index=True)
    name = Column(String(64), nullable=False, default="")
    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)
    expires_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
    last_used_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="api_tokens")


class WorkflowSchedule(Base):
    """A persisted recurring workflow schedule (schema v8).

    The row is the source of truth; APScheduler jobs are rebuilt from it on
    every process start.  ``workflow_json`` snapshots the validated workflow
    at creation time so a later edit to a profile cannot silently change what
    an existing schedule executes.
    """

    __tablename__ = "workflow_schedules"

    id = Column(Integer, primary_key=True)
    name = Column(String(64), unique=True, nullable=False, index=True)
    profile = Column(String(128), nullable=False, default="")
    workflow_json = Column(Text, nullable=False, default="")  # Workflow.to_dict()
    target = Column(String(255), nullable=False, default="")
    scope = Column(String(255), nullable=False, default="")
    trigger_type = Column(String(16), nullable=False, default="daily")
    hour = Column(Integer, nullable=True)
    minute = Column(Integer, nullable=True)
    interval_minutes = Column(Integer, nullable=True)
    persist = Column(Boolean, nullable=False, default=True)
    enabled = Column(Boolean, nullable=False, default=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)
    updated_at = Column(DateTime, nullable=False, default=_utcnow)
    last_run_at = Column(DateTime, nullable=True)
    last_run_id = Column(Integer, nullable=True)
    last_status = Column(String(16), nullable=False, default="")
    last_error = Column(Text, nullable=False, default="")

    creator = relationship("User")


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
    """A host in the engagement's target inventory.

    Rows are created automatically by network scans and explicitly through the
    ``targets`` CLI/console, then enriched with tags, criticality, ownership and
    a lifecycle status.  Inventory rows are metadata only: findings and runs
    stay canonical, and deleting a target detaches (never deletes) its runs.
    """

    __tablename__ = "targets"

    id = Column(Integer, primary_key=True)
    name = Column(String(128), nullable=False)
    host = Column(String(255), nullable=False, index=True)
    ip = Column(String(45), nullable=True)
    description = Column(Text, nullable=False, default="")
    tags = Column(Text, nullable=False, default="")
    criticality = Column(String(16), nullable=False, default="info")
    status = Column(String(16), nullable=False, default="active")
    owner = Column(String(64), nullable=True)
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime, nullable=False, default=_utcnow)
    updated_at = Column(DateTime, nullable=False, default=_utcnow)

    creator = relationship("User", back_populates="targets")
    scans = relationship("Scan", back_populates="target_record", cascade="all, delete-orphan")


class Scan(Base):
    """A persisted run of any finding-producing module.

    Historically this table was a network-scan archive (``raw_result`` plus
    child ``Vulnerability`` rows).  Schema v7 turns it into the generic run
    ledger: every module records ``module``/``target``/timestamps here and
    binds its canonical findings through ``findings.run_id``.  ``scan_type``
    is the legacy NOT NULL column and mirrors ``module``.
    """

    __tablename__ = "scans"

    id = Column(Integer, primary_key=True)
    target_id = Column(Integer, ForeignKey("targets.id"), nullable=True, index=True)
    module = Column(String(32), nullable=False, default="scan")
    target = Column(String(255), nullable=False, default="", index=True)
    scan_type = Column(String(32), nullable=False)
    options = Column(Text, nullable=False, default="{}")  # JSON
    status = Column(String(16), nullable=False, default="pending")
    started_at = Column(DateTime, nullable=False, default=_utcnow)
    finished_at = Column(DateTime, nullable=True)
    raw_result = Column(Text, nullable=False, default="")  # JSON (scan archive)
    error = Column(Text, nullable=False, default="")
    created_by = Column(Integer, ForeignKey("users.id"), nullable=True)

    target_record = relationship("Target", back_populates="scans")
    vulnerabilities = relationship(
        "Vulnerability", back_populates="scan", cascade="all, delete-orphan"
    )

    __table_args__ = (Index("ix_scans_module_started", "module", "started_at"),)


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


class FindingRecord(Base):
    """A canonical, cross-module security finding (``core.findings.Finding``).

    Every analysis module (scan, webapp, defensive, recon, password) maps its
    own result dialect into the shared :class:`Finding` shape; rows here feed
    the ``sentinelsx findings`` CLI, report generation and (later) diffing.
    Duplicates across runs are intentional: repeated fingerprints are what a
    baseline diff will compare.
    """

    __tablename__ = "findings"
    #: Composite indexes for the hot queries: run diffing / triage lookups
    #: (target+module+status, fingerprint+time), dashboards and the API
    #: (severity+status).  Kept in sync by migration v4 -> v5.
    __table_args__ = (
        Index("ix_findings_target_module_status", "target", "module", "status"),
        Index("ix_findings_fingerprint_seen", "fingerprint", "discovered_at"),
        Index("ix_findings_severity_status", "severity", "status"),
    )

    id = Column(String(36), primary_key=True)  # finding UUID (not the row PK)
    module = Column(String(32), nullable=False, index=True)
    category = Column(String(32), nullable=False, index=True)
    title = Column(String(256), nullable=False)
    severity = Column(String(16), nullable=False, default="info", index=True)
    cvss = Column(Float, nullable=True)
    target = Column(String(255), nullable=False, default="", index=True)
    port = Column(Integer, nullable=True)
    evidence = Column(Text, nullable=False, default="")
    remediation = Column(Text, nullable=False, default="")
    discovered_at = Column(DateTime, nullable=False, default=_utcnow, index=True)
    fingerprint = Column(String(64), nullable=False, index=True)
    raw = Column(Text, nullable=False, default="")  # JSON of module-specific data
    run_id = Column(Integer, nullable=True, index=True)  # scans.id (run ledger)
    # -- v4: engagement model -------------------------------------------------
    cvss_vector = Column(String(128), nullable=True)
    cvss_source = Column(String(16), nullable=False, default="none")
    confidence = Column(String(16), nullable=False, default="")
    status = Column(String(16), nullable=False, default="new", index=True)
    tags = Column(Text, nullable=False, default="")  # JSON list
    cwe = Column(Text, nullable=False, default="")  # JSON list
    references = Column(Text, nullable=False, default="")  # JSON list
    first_seen_at = Column(DateTime, nullable=True)
    last_seen_at = Column(DateTime, nullable=True, index=True)
    occurrence_count = Column(Integer, nullable=False, default=1)
    assignee = Column(String(64), nullable=True)

    @classmethod
    def from_finding(
        cls, finding: Any, run_id: int | None = None
    ) -> "FindingRecord":
        """Build a row from a :class:`~sentinelsx.core.findings.Finding`.

        Duck-typed (no import of the Finding class) to avoid an import cycle
        *and* so modules can pass plain mapping-dicts with the same keys.
        """
        from datetime import datetime

        discovered = finding.discovered_at
        if isinstance(discovered, str):
            try:
                discovered = datetime.fromisoformat(discovered)
            except ValueError:  # pragma: no cover - defensive
                discovered = _utcnow()

        def _stamp(value: Any) -> Any:
            if not value:
                return discovered
            if isinstance(value, datetime):
                return value
            try:
                return datetime.fromisoformat(str(value))
            except ValueError:  # pragma: no cover - defensive
                return discovered

        raw = finding.raw
        if raw and not isinstance(raw, str):
            raw = _encode_json(raw)
        return cls(
            id=finding.id,
            module=finding.module,
            category=finding.category,
            title=finding.title,
            severity=finding.severity,
            cvss=finding.cvss,
            target=finding.target,
            port=finding.port,
            evidence=finding.evidence,
            remediation=finding.remediation,
            discovered_at=discovered,
            fingerprint=finding.fingerprint,
            raw=raw or "",
            run_id=run_id,
            cvss_vector=getattr(finding, "cvss_vector", None),
            cvss_source=getattr(finding, "cvss_source", "none") or "none",
            confidence=getattr(finding, "confidence", "") or "",
            status=getattr(finding, "status", "new") or "new",
            tags=_encode_json(list(getattr(finding, "tags", []) or [])),
            cwe=_encode_json(list(getattr(finding, "cwe", []) or [])),
            references=_encode_json(list(getattr(finding, "references", []) or [])),
            first_seen_at=_stamp(getattr(finding, "first_seen_at", "")),
            last_seen_at=_stamp(getattr(finding, "last_seen_at", "")),
            occurrence_count=int(getattr(finding, "occurrence_count", 1) or 1),
            assignee=getattr(finding, "assignee", None),
        )


def _encode_json(value: Any) -> str:
    import json

    return json.dumps(value, default=str)


def create_all() -> None:
    """Create all tables on the current engine (alias for readability)."""
    init_db()


def latest_run_id(target: str) -> int | None:
    """Return the most recent scans.id for *target* (by host), or None."""
    if SessionLocal is None:
        return None
    session = get_session()
    try:
        row = (
            session.query(Scan.id)
            .join(Target, Scan.target_id == Target.id)
            .filter(Target.host == target)
            .order_by(Scan.id.desc())
            .first()
        )
        return None if row is None else int(row[0])
    finally:
        session.close()


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    init_db()
    print("tables:", ", ".join(sorted(Base.metadata.tables)))
    print("db path default:", _default_db_path())
    print("sample timestamp:", now_utc_iso())
