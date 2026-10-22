"""Generic run ledger for every finding-producing module.

The ``scans`` table started life as a network-scan archive (raw JSON + child
vulnerability rows).  Schema v7 repurposes it as a small *run* ledger: each
module that persists findings records one row (module, target, status,
timestamps, options) and binds its findings through ``findings.run_id``.
The raw scan archive is still stored for network scans, but nothing depends on
it any more - the canonical source of truth remains the findings table.

The helpers here are deliberately small and transport-agnostic so the CLI, the
web console and tests all read the same rows.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func

from . import database
from .database import FindingRecord, Scan

#: Lifecycle states accepted by :func:`record_run` / :func:`finish_run`.
RUN_STATUSES = ("running", "finished", "failed")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def parse_timestamp(value: Any) -> datetime | None:
    """Best-effort parse of a producer timestamp (ISO string or datetime)."""
    if isinstance(value, datetime):
        return value
    if isinstance(value, str) and value.strip():
        try:
            return datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    return None


def _parse_options(value: Any) -> dict[str, Any]:
    if not value:
        return {}
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _run_dict(row: Scan, finding_count: int = 0) -> dict[str, Any]:
    return {
        "id": int(row.id),
        "module": row.module or "scan",
        "target": row.target or "",
        "scan_type": row.scan_type,
        "status": row.status,
        "options": _parse_options(row.options),
        "started_at": _iso(row.started_at),
        "finished_at": _iso(row.finished_at),
        "error": row.error or "",
        "created_by": row.created_by,
        "finding_count": int(finding_count),
    }


def record_run(
    module: str,
    target: str,
    *,
    status: str = "finished",
    options: dict[str, Any] | None = None,
    target_id: int | None = None,
    raw_result: str = "",
    error: str = "",
    started_at: datetime | None = None,
    finished_at: datetime | None = None,
    created_by: int | None = None,
) -> int:
    """Insert a run row and return its id.

    ``running`` rows leave ``finished_at`` empty; ``finished``/``failed`` rows
    default it to now.  ``scan_type`` mirrors ``module`` for the legacy NOT
    NULL column so no call site needs to know about that history.
    """
    if status not in RUN_STATUSES:
        raise ValueError(
            f"invalid run status {status!r} (expected one of {', '.join(RUN_STATUSES)})"
        )
    module = (module or "").strip().lower()[:32] or "unknown"
    target = str(target or "").strip()[:255]
    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        now = _now()
        row = Scan(
            target_id=target_id,
            module=module,
            target=target,
            scan_type=module,
            options=json.dumps(options or {}, default=str),
            status=status,
            started_at=started_at or now,
            finished_at=(
                finished_at
                or (now if status in ("finished", "failed") else None)
            ),
            raw_result=raw_result or "",
            error=(error or "")[:1000],
            created_by=created_by,
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return int(row.id)
    finally:
        session.close()


def finish_run(run_id: int, status: str = "finished", error: str = "") -> bool:
    """Close a ``running`` run. Returns False for an unknown id."""
    if status not in RUN_STATUSES:
        raise ValueError(
            f"invalid run status {status!r} (expected one of {', '.join(RUN_STATUSES)})"
        )
    if database.SessionLocal is None:
        return False
    session = database.get_session()
    try:
        row = session.get(Scan, int(run_id))
        if row is None:
            return False
        row.status = status
        row.finished_at = _now()
        if error:
            row.error = error[:1000]
        session.commit()
        return True
    finally:
        session.close()


def list_runs(
    module: str | None = None,
    target: str | None = None,
    status: str | None = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Return runs newest-first with their finding counts."""
    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        query = (
            session.query(Scan, func.count(FindingRecord.id))
            .outerjoin(FindingRecord, FindingRecord.run_id == Scan.id)
            .group_by(Scan.id)
            .order_by(Scan.started_at.desc(), Scan.id.desc())
        )
        if module:
            query = query.filter(Scan.module == module.strip().lower())
        if target:
            query = query.filter(Scan.target.startswith(target.strip()))
        if status:
            query = query.filter(Scan.status == status.strip().lower())
        if offset and int(offset) > 0:
            query = query.offset(int(offset))
        if limit:
            query = query.limit(int(limit))
        return [_run_dict(row, count) for row, count in query.all()]
    finally:
        session.close()


def recent_runs(
    module: str,
    target: str,
    *,
    limit: int = 2,
    status: str | None = "finished",
) -> list[dict[str, Any]]:
    """Return the newest runs for an *exact* target/module, oldest first.

    Unlike :func:`list_runs`, this includes runs with zero findings, which is
    what diffing needs: a clean scan must become the new baseline instead of
    silently reusing the previous run that still had findings.
    """
    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        query = session.query(Scan).filter(
            Scan.module == module.strip().lower(),
            Scan.target == str(target),
        )
        if status:
            query = query.filter(Scan.status == status)
        rows = query.order_by(Scan.id.desc()).limit(max(0, int(limit))).all()
        entries: list[dict[str, Any]] = []
        for row in reversed(rows):
            count = (
                session.query(func.count())
                .select_from(FindingRecord)
                .filter(FindingRecord.run_id == row.id)
                .scalar()
            )
            entries.append(_run_dict(row, int(count or 0)))
        return entries
    finally:
        session.close()


def count_runs(
    module: str | None = None,
    target: str | None = None,
    status: str | None = None,
) -> int:
    """Count runs matching the shared filters (for pagination)."""
    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        query = session.query(func.count()).select_from(Scan)
        if module:
            query = query.filter(Scan.module == module.strip().lower())
        if target:
            query = query.filter(Scan.target.startswith(target.strip()))
        if status:
            query = query.filter(Scan.status == status.strip().lower())
        return int(query.scalar() or 0)
    finally:
        session.close()


def get_run(run_id: int) -> dict[str, Any] | None:
    """Return one run with its finding count, or None."""
    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        row = session.get(Scan, int(run_id))
        if row is None:
            return None
        count = (
            session.query(func.count())
            .select_from(FindingRecord)
            .filter(FindingRecord.run_id == int(run_id))
            .scalar()
        )
        return _run_dict(row, int(count or 0))
    finally:
        session.close()


__all__ = [
    "RUN_STATUSES",
    "count_runs",
    "finish_run",
    "get_run",
    "list_runs",
    "parse_timestamp",
    "recent_runs",
    "record_run",
]
