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

from sqlalchemy import LargeBinary, cast, func, select
from sqlalchemy.orm import defer

from . import database
from .database import FindingRecord, Scan, Vulnerability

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


def _raw_length() -> Any:
    """SQL expression for the UTF-8 size of the raw archive (bytes)."""
    # ``length(text)`` counts characters in SQLite; casting to BLOB makes the
    # database count bytes instead, which is what storage reporting needs.
    return func.length(cast(Scan.raw_result, LargeBinary))


def _raw_sizes(session: Any, run_ids: list[int]) -> dict[int, int]:
    """Return ``{run_id: raw archive bytes}`` without loading the archive."""
    if not run_ids:
        return {}
    rows = (
        session.query(Scan.id, _raw_length())
        .filter(Scan.id.in_(run_ids))
        .all()
    )
    return {int(run_id): int(size or 0) for run_id, size in rows}


def _run_dict(
    row: Scan,
    finding_count: int = 0,
    raw_bytes: int = 0,
) -> dict[str, Any]:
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
        "raw_bytes": int(raw_bytes),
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
    *,
    exact_target: bool = False,
) -> list[dict[str, Any]]:
    """Return runs newest-first with their finding counts.

    ``target`` is a prefix by default (the historical CLI behaviour).  The
    asset detail view passes ``exact_target=True`` so ``a.local`` cannot pull
    in ``a.local.evil``.
    """
    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        query = (
            session.query(Scan, func.count(FindingRecord.id))
            .options(defer(Scan.raw_result))  # type: ignore[arg-type]
            .outerjoin(FindingRecord, FindingRecord.run_id == Scan.id)
            .group_by(Scan.id)
            .order_by(Scan.started_at.desc(), Scan.id.desc())
        )
        if module:
            query = query.filter(Scan.module == module.strip().lower())
        if target:
            if exact_target:
                query = query.filter(Scan.target == target.strip())
            else:
                query = query.filter(Scan.target.startswith(target.strip()))
        if status:
            query = query.filter(Scan.status == status.strip().lower())
        if offset and int(offset) > 0:
            query = query.offset(int(offset))
        if limit:
            query = query.limit(int(limit))
        rows = query.all()
        sizes = _raw_sizes(session, [int(row.id) for row, _count in rows])
        return [
            _run_dict(row, count, sizes.get(int(row.id), 0))
            for row, count in rows
        ]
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
        query = (
            session.query(Scan)
            .options(defer(Scan.raw_result))  # type: ignore[arg-type]
            .filter(
                Scan.module == module.strip().lower(),
                Scan.target == str(target),
            )
        )
        if status:
            query = query.filter(Scan.status == status)
        rows = query.order_by(Scan.id.desc()).limit(max(0, int(limit))).all()
        sizes = _raw_sizes(session, [int(row.id) for row in rows])
        entries: list[dict[str, Any]] = []
        for row in reversed(rows):
            count = (
                session.query(func.count())
                .select_from(FindingRecord)
                .filter(FindingRecord.run_id == row.id)
                .scalar()
            )
            entries.append(
                _run_dict(row, int(count or 0), sizes.get(int(row.id), 0))
            )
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
        row = (
            session.query(Scan)
            .options(defer(Scan.raw_result))  # type: ignore[arg-type]
            .filter(Scan.id == int(run_id))
            .one_or_none()
        )
        if row is None:
            return None
        count = (
            session.query(func.count())
            .select_from(FindingRecord)
            .filter(FindingRecord.run_id == int(run_id))
            .scalar()
        )
        sizes = _raw_sizes(session, [int(run_id)])
        return _run_dict(row, int(count or 0), sizes.get(int(run_id), 0))
    finally:
        session.close()


def storage_stats() -> dict[str, Any]:
    """Return database and raw-archive size accounting for the run ledger."""
    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        runs = int(
            session.query(func.count()).select_from(Scan).scalar() or 0
        )
        findings = int(
            session.query(func.count())
            .select_from(FindingRecord)
            .scalar()
            or 0
        )
        linked = int(
            session.query(func.count())
            .select_from(FindingRecord)
            .filter(FindingRecord.run_id.is_not(None))
            .scalar()
            or 0
        )
        raw_runs = int(
            session.query(func.count())
            .select_from(Scan)
            .filter(_raw_length() > 0)
            .scalar()
            or 0
        )
        raw_bytes = int(
            session.query(func.coalesce(func.sum(_raw_length()), 0)).scalar() or 0
        )
        by_status = {
            str(state): int(count)
            for state, count in session.query(
                Scan.status, func.count()
            )
            .group_by(Scan.status)
            .all()
        }
        by_module = {
            str(name): int(count)
            for name, count in session.query(
                Scan.module, func.count()
            )
            .group_by(Scan.module)
            .all()
        }
        oldest = session.query(func.min(Scan.started_at)).scalar()
        newest = session.query(func.max(Scan.started_at)).scalar()
        return {
            "database_bytes": database.database_size_bytes(),
            "runs": runs,
            "findings": findings,
            "linked_findings": linked,
            "raw_runs": raw_runs,
            "raw_bytes": raw_bytes,
            "runs_by_status": by_status,
            "runs_by_module": by_module,
            "oldest_run": _iso(oldest),
            "newest_run": _iso(newest),
        }
    finally:
        session.close()


def prune_runs(
    before: datetime,
    *,
    raw_only: bool = False,
    module: str | None = None,
    target: str | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    """Delete old runs, or clear only their raw archive, before *before*.

    Canonical findings are never deleted: when a run row is removed its
    findings keep their data and simply lose the historical ``run_id`` link.
    Network archives (``scans.raw_result`` and legacy child vulnerability
    rows) are removed with the run.  Running/pending runs are always skipped.

    Returns a report with ``matched``, ``changed`` (0 in dry-run mode),
    ``detached_findings``, ``deleted_vulnerabilities``, ``freed_bytes`` and
    ``skipped_active``.  The caller is responsible for auditing real actions.
    """
    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        module_text = None
        if module is not None:
            module_text = module.strip().lower()
            if not module_text:
                raise ValueError("module must not be blank")
        target_text = None
        if target is not None:
            target_text = target.strip()
            if not target_text:
                raise ValueError("target must not be blank")
        filters = [Scan.started_at < before]
        if module_text:
            filters.append(Scan.module == module_text)
        if target_text:
            filters.append(Scan.target.startswith(target_text))
        skipped_active = int(
            session.query(func.count())
            .select_from(Scan)
            .filter(*filters, Scan.status.notin_(("finished", "failed")))
            .scalar()
            or 0
        )
        condition = [*filters, Scan.status.in_(("finished", "failed"))]
        if raw_only:
            condition.append(_raw_length() > 0)
        matched = int(
            session.query(func.count())
            .select_from(Scan)
            .filter(*condition)
            .scalar()
            or 0
        )
        # Use a scalar subquery instead of materialising ids: a long-lived
        # ledger can contain more runs than an SQLite IN(...) list can hold.
        run_ids = session.query(Scan.id).filter(*condition).subquery()
        selected_ids = select(run_ids.c.id)
        freed_bytes = int(
            session.query(func.coalesce(func.sum(_raw_length()), 0))
            .filter(*condition)
            .scalar()
            or 0
        )
        detached = 0
        deleted_vulns = 0
        if not raw_only:
            detached = int(
                session.query(func.count())
                .select_from(FindingRecord)
                .filter(FindingRecord.run_id.in_(selected_ids))
                .scalar()
                or 0
            )
            deleted_vulns = int(
                session.query(func.count())
                .select_from(Vulnerability)
                .filter(Vulnerability.scan_id.in_(selected_ids))
                .scalar()
                or 0
            )
        changed = 0
        if not dry_run and matched:
            if raw_only:
                changed = int(
                    session.query(Scan)
                    .filter(*condition)
                    .update({Scan.raw_result: ""}, synchronize_session=False)
                )
            else:
                session.query(FindingRecord).filter(
                    FindingRecord.run_id.in_(selected_ids)
                ).update(
                    {FindingRecord.run_id: None},
                    synchronize_session=False,
                )
                # Bulk deletes bypass ORM cascades; remove legacy scan children
                # explicitly so no orphan rows survive without their run.
                session.query(Vulnerability).filter(
                    Vulnerability.scan_id.in_(selected_ids)
                ).delete(synchronize_session=False)
                changed = int(
                    session.query(Scan)
                    .filter(*condition)
                    .delete(synchronize_session=False)
                )
            session.commit()
        return {
            "dry_run": bool(dry_run),
            "raw_only": bool(raw_only),
            "matched": matched,
            "changed": changed,
            "detached_findings": detached,
            "deleted_vulnerabilities": deleted_vulns,
            "freed_bytes": freed_bytes,
            "skipped_active": skipped_active,
        }
    finally:
        session.close()


__all__ = [
    "RUN_STATUSES",
    "count_runs",
    "finish_run",
    "get_run",
    "list_runs",
    "parse_timestamp",
    "prune_runs",
    "recent_runs",
    "record_run",
    "storage_stats",
]
