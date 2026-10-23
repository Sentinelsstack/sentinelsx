"""Persisted target inventory (schema v9).

Network scans have always recorded the hosts they touched, but the ``targets``
table was only an internal parent for scan rows.  This module turns it into a
small asset inventory shared by the CLI, the web console and the JSON API:

* explicit create/update/delete with tags, criticality, lifecycle status and an
  owner;
* per-target rollups (findings by severity, open findings, runs, schedules);
* CSV/JSON import and export for teams that keep their asset list elsewhere.

Inventory rows are **metadata only**.  Findings and runs remain the canonical
record, deleting a target detaches its runs (``target_id`` becomes NULL) and
never deletes findings.  Every mutation is written to the audit log.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy import func, or_

from . import database
from .database import FindingRecord, Scan, Target, WorkflowSchedule
from .findings import SEVERITIES, STATUSES
from .utils import normalize_target, validate_host

#: Lifecycle states accepted for an inventory row.
TARGET_STATUSES = ("active", "monitoring", "retired")

#: Criticality reuses the shared severity vocabulary.
TARGET_CRITICALITIES = SEVERITIES

#: Findings still considered open on a target rollup.
OPEN_FINDING_STATUSES = tuple(
    status for status in STATUSES if status not in ("closed", "false_positive")
)

#: Bounds that keep an inventory row easy to render and export.
MAX_TAGS = 20
MAX_TAG_LENGTH = 32
MAX_DESCRIPTION = 2000

_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_.:-]{0,31}$")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if getattr(value, "tzinfo", None) is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _session() -> Any:
    if database.SessionLocal is None:
        database.init_db()
    return database.get_session()


def _audit(actor: str, action: str, details: str) -> None:
    """Best-effort audit helper (a completed change must not be lost)."""
    try:
        from .audit import log_event

        log_event(user=actor, action=action, details=details)
    except Exception:  # noqa: BLE001 - auditing is best effort
        pass


# -- validation ----------------------------------------------------------------


def normalise_host(value: Any) -> str:
    """Return the canonical bare host for an inventory entry.

    URLs are reduced to their host and names are lower-cased; CIDR ranges are
    rejected because an inventory row is a single asset, not a scan spec.
    """
    text = str(value or "").strip()
    if not text:
        raise ValueError("target host must not be empty")
    try:
        host = validate_host(normalize_target(text))
    except ValueError as exc:
        raise ValueError(f"invalid target host {text!r}: {exc}") from exc
    return host.lower()


def _normalise_ip(value: Any) -> str | None:
    text = str(value or "").strip()
    if not text:
        return None
    try:
        return str(ipaddress.ip_address(text))
    except ValueError as exc:
        raise ValueError(f"invalid target IP {text!r}: {exc}") from exc


def normalise_tags(value: Any) -> list[str]:
    """Normalise tags to a sorted, lower-case, de-duplicated list.

    Accepts a list/tuple/set or a comma/semicolon separated string.  Tags are
    restricted so they can be rendered in HTML/CSV and used in URL filters
    without escaping surprises.
    """
    if value is None:
        return []
    if isinstance(value, str):
        raw = [part.strip() for part in value.replace(";", ",").split(",")]
    elif isinstance(value, (list, tuple, set)):
        raw = [str(part).strip() for part in value]
    else:
        raise ValueError("tags must be a list or a comma-separated string")
    tags: set[str] = set()
    for part in raw:
        if not part:
            continue
        tag = part.lower()
        if not _TAG_RE.fullmatch(tag):
            raise ValueError(
                f"invalid tag {part!r}: use letters, digits, '.', '_', ':' or "
                f"'-' (max {MAX_TAG_LENGTH} characters)"
            )
        tags.add(tag)
    if len(tags) > MAX_TAGS:
        raise ValueError(f"a target may carry at most {MAX_TAGS} tags")
    return sorted(tags)


def _tags_storage(tags: list[str]) -> str:
    """Store tags with sentinels so exact filtering is a simple LIKE."""
    return f",{','.join(tags)}," if tags else ""


def parse_tags(stored: str | None) -> list[str]:
    """Return the tag list from a stored sentinel-wrapped value."""
    return [part for part in str(stored or "").strip(",").split(",") if part]


def validate_target_status(value: Any) -> str:
    status = str(value or "").strip().lower()
    if status not in TARGET_STATUSES:
        raise ValueError(
            f"target status must be one of {', '.join(TARGET_STATUSES)}"
        )
    return status


def validate_criticality(value: Any) -> str:
    criticality = str(value or "").strip().lower()
    if criticality not in TARGET_CRITICALITIES:
        raise ValueError(
            "criticality must be one of " + ", ".join(TARGET_CRITICALITIES)
        )
    return criticality


def _clean_text(value: Any, *, field: str, limit: int) -> str:
    text = str(value or "").strip()
    if len(text) > limit:
        raise ValueError(f"{field} must be {limit} characters or fewer")
    return text


def _clean_fields(record: dict[str, Any], *, creating: bool) -> dict[str, Any]:
    """Validate the mutable fields of an inventory record.

    Import/update semantics are intentionally conservative: blank values in a
    partial record leave the existing value untouched.  ``creating`` fills the
    defaults a fresh row needs.
    """
    fields: dict[str, Any] = {}
    provided = {
        key: value
        for key, value in record.items()
        if value is not None and str(value).strip() != ""
    }
    if "name" in provided:
        name = _clean_text(provided["name"], field="name", limit=128)
        if name:
            fields["name"] = name
    elif creating:
        fields["name"] = ""
    if "ip" in provided:
        fields["ip"] = _normalise_ip(provided["ip"])
    elif creating:
        fields["ip"] = None
    if "description" in provided:
        fields["description"] = _clean_text(
            provided["description"], field="description", limit=MAX_DESCRIPTION
        )
    elif creating:
        fields["description"] = ""
    if "tags" in provided:
        fields["tags"] = _tags_storage(normalise_tags(provided["tags"]))
    elif creating:
        fields["tags"] = ""
    if "criticality" in provided:
        fields["criticality"] = validate_criticality(provided["criticality"])
    elif creating:
        fields["criticality"] = "info"
    if "status" in provided:
        fields["status"] = validate_target_status(provided["status"])
    elif creating:
        fields["status"] = "active"
    if "owner" in provided:
        fields["owner"] = _clean_text(provided["owner"], field="owner", limit=64)
    elif creating:
        fields["owner"] = None
    return fields


# -- serialisation and rollups -------------------------------------------------


def _empty_stats() -> dict[str, Any]:
    return {
        "findings": {
            "total": 0,
            "open": 0,
            "by_severity": {severity: 0 for severity in SEVERITIES},
            "open_by_severity": {severity: 0 for severity in SEVERITIES},
        },
        "runs": {"total": 0, "last_run_at": None, "last_status": ""},
        "schedules": 0,
    }


def _stats_for_hosts(session: Any, hosts: list[str]) -> dict[str, dict[str, Any]]:
    """Aggregate findings/runs/schedules for *hosts* in a handful of queries."""
    stats = {host: _empty_stats() for host in hosts}
    if not hosts:
        return stats

    finding_rows = (
        session.query(
            FindingRecord.target,
            FindingRecord.severity,
            FindingRecord.status,
            func.count(),
        )
        .filter(FindingRecord.target.in_(hosts))
        .group_by(FindingRecord.target, FindingRecord.severity, FindingRecord.status)
        .all()
    )
    for host, severity, status, count in finding_rows:
        entry = stats.get(str(host))
        if entry is None:
            continue
        total = int(count or 0)
        entry["findings"]["total"] += total
        bucket = entry["findings"]["by_severity"]
        if severity in bucket:
            bucket[severity] += total
        if status in OPEN_FINDING_STATUSES:
            entry["findings"]["open"] += total
            open_bucket = entry["findings"]["open_by_severity"]
            if severity in open_bucket:
                open_bucket[severity] += total

    run_rows = (
        session.query(Scan.target, func.count(Scan.id), func.max(Scan.finished_at))
        .filter(Scan.target.in_(hosts))
        .group_by(Scan.target)
        .all()
    )
    for host, count, last_finished in run_rows:
        entry = stats.get(str(host))
        if entry is None:
            continue
        entry["runs"]["total"] = int(count or 0)
        entry["runs"]["last_run_at"] = _iso(last_finished)

    latest_ids = (
        session.query(Scan.target, func.max(Scan.id))
        .filter(Scan.target.in_(hosts))
        .group_by(Scan.target)
        .all()
    )
    ids = [int(run_id) for _host, run_id in latest_ids if run_id is not None]
    if ids:
        for run in session.query(
            Scan.id, Scan.target, Scan.status, Scan.started_at, Scan.finished_at
        ).filter(Scan.id.in_(ids)):
            entry = stats.get(str(run.target))
            if entry is None:
                continue
            entry["runs"]["last_status"] = run.status or ""
            entry["runs"]["last_run_at"] = _iso(run.finished_at or run.started_at)

    schedule_rows = (
        session.query(WorkflowSchedule.target, func.count())
        .filter(WorkflowSchedule.target.in_(hosts))
        .group_by(WorkflowSchedule.target)
        .all()
    )
    for host, count in schedule_rows:
        entry = stats.get(str(host))
        if entry is not None:
            entry["schedules"] = int(count or 0)
    return stats


def _target_dict(row: Any, stats: dict[str, Any] | None = None) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": int(row.id),
        "name": row.name or "",
        "host": row.host,
        "ip": row.ip or "",
        "description": row.description or "",
        "tags": parse_tags(row.tags),
        "criticality": row.criticality or "info",
        "status": row.status or "active",
        "owner": row.owner or "",
        "created_by": row.created_by,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at or row.created_at),
    }
    if stats is not None:
        payload["stats"] = stats
    return payload


# -- filtering -----------------------------------------------------------------


def _filter_query(
    query: Any,
    *,
    status: str | None = None,
    criticality: str | None = None,
    tag: str | None = None,
    search: str | None = None,
) -> Any:
    if status:
        query = query.filter(Target.status == validate_target_status(status))
    if criticality:
        query = query.filter(
            Target.criticality == validate_criticality(criticality)
        )
    if tag:
        tags = normalise_tags(tag)
        if len(tags) != 1:
            raise ValueError("tag filter accepts exactly one tag")
        query = query.filter(Target.tags.like(f"%,{tags[0]},%"))
    if search:
        pattern = f"%{str(search).strip()}%"
        query = query.filter(
            or_(
                Target.host.ilike(pattern),
                Target.name.ilike(pattern),
                Target.owner.ilike(pattern),
                Target.description.ilike(pattern),
                Target.tags.ilike(pattern),
            )
        )
    return query


# -- CRUD ----------------------------------------------------------------------


def add_target(
    host: str,
    *,
    name: str | None = None,
    ip: str | None = None,
    description: str = "",
    tags: Any = None,
    criticality: str = "info",
    status: str = "active",
    owner: str | None = None,
    created_by: int | None = None,
    actor: str = "cli",
) -> dict[str, Any]:
    """Add one host to the inventory and return it with rollup stats."""
    normalised = normalise_host(host)
    fields = _clean_fields(
        {
            "name": name or normalised,
            "ip": ip,
            "description": description,
            "tags": tags,
            "criticality": criticality,
            "status": status,
            "owner": owner,
        },
        creating=True,
    )
    session = _session()
    try:
        existing = (
            session.query(Target).filter(Target.host == normalised).first()
        )
        if existing is not None:
            raise ValueError(f"target {normalised!r} is already in the inventory")
        now = _now()
        row = Target(
            host=normalised,
            created_at=now,
            updated_at=now,
            created_by=created_by,
            **fields,
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        target_id = int(row.id)
    finally:
        session.close()
    _audit(actor, "target.create", f"id={target_id} host={normalised}")
    result = get_target(target_id)
    assert result is not None  # the row was just committed
    return result


def list_targets(
    *,
    status: str | None = None,
    criticality: str | None = None,
    tag: str | None = None,
    search: str | None = None,
    limit: int = 200,
    offset: int = 0,
) -> list[dict[str, Any]]:
    """Return inventory rows with rollup stats, ordered by host."""
    session = _session()
    try:
        query = _filter_query(
            session.query(Target),
            status=status,
            criticality=criticality,
            tag=tag,
            search=search,
        )
        query = (
            query.order_by(Target.host)
            .offset(max(0, int(offset)))
            .limit(max(0, int(limit)))
        )
        rows = query.all()
        hosts = [str(row.host) for row in rows]
        stats = _stats_for_hosts(session, hosts)
        return [_target_dict(row, stats[str(row.host)]) for row in rows]
    finally:
        session.close()


def count_targets(
    *,
    status: str | None = None,
    criticality: str | None = None,
    tag: str | None = None,
    search: str | None = None,
) -> int:
    """Count inventory rows matching the shared filters."""
    session = _session()
    try:
        query = _filter_query(
            session.query(Target),
            status=status,
            criticality=criticality,
            tag=tag,
            search=search,
        )
        return int(query.count())
    finally:
        session.close()


def get_target(target_id: int) -> dict[str, Any] | None:
    """Return one inventory row and its rollup stats, or ``None``."""
    session = _session()
    try:
        row = session.get(Target, int(target_id))
        if row is None:
            return None
        stats = _stats_for_hosts(session, [str(row.host)])
        return _target_dict(row, stats[str(row.host)])
    finally:
        session.close()


def find_target(host: str) -> dict[str, Any] | None:
    """Return the inventory row for *host* (case-insensitive), or ``None``."""
    normalised = normalise_host(host)
    session = _session()
    try:
        row = session.query(Target).filter(Target.host == normalised).first()
        if row is None:
            return None
        stats = _stats_for_hosts(session, [normalised])
        return _target_dict(row, stats[normalised])
    finally:
        session.close()


def update_target(
    target_id: int,
    *,
    actor: str = "cli",
    **changes: Any,
) -> dict[str, Any]:
    """Update mutable inventory fields; raises ``LookupError`` when missing.

    ``host`` is immutable (findings/runs are keyed by it).  Only supplied
    fields are changed, so a CLI/API caller can patch one attribute.
    """
    allowed = {
        "name",
        "ip",
        "description",
        "tags",
        "criticality",
        "status",
        "owner",
    }
    unknown = set(changes) - allowed
    if unknown:
        raise ValueError(
            "unknown target field(s): " + ", ".join(sorted(unknown))
        )
    if not changes:
        raise ValueError("no target fields to update")
    session = _session()
    try:
        row: Any = session.get(Target, int(target_id))
        if row is None:
            raise LookupError(f"no target with id {target_id}")
        fields = _clean_fields(changes, creating=False)
        if "owner" in changes and not str(changes.get("owner") or "").strip():
            fields["owner"] = None
        for key, value in fields.items():
            setattr(row, key, value)
        if "name" in fields and not fields["name"]:
            row.name = row.host
        row.updated_at = _now()
        session.commit()
        session.refresh(row)
        host = str(row.host)
    finally:
        session.close()
    _audit(
        actor,
        "target.update",
        f"id={target_id} host={host} fields={','.join(sorted(changes))}",
    )
    result = get_target(int(target_id))
    assert result is not None
    return result


def delete_target(target_id: int, *, actor: str = "cli") -> bool:
    """Delete an inventory row, detaching its runs but keeping findings.

    Returns ``False`` when the id does not exist.  The ``targets`` relationship
    cascades to scan rows, so heavy lifting is done explicitly first: every
    run keeps its history but loses the inventory link (``target_id=NULL``).
    """
    session = _session()
    try:
        row: Any = session.get(Target, int(target_id))
        if row is None:
            return False
        host = str(row.host)
        session.query(Scan).filter(Scan.target_id == int(target_id)).update(
            {Scan.target_id: None}, synchronize_session=False
        )
        session.delete(row)
        session.commit()
    finally:
        session.close()
    _audit(actor, "target.delete", f"id={target_id} host={host} runs=detached")
    return True


# -- import / export -----------------------------------------------------------


def _resolve_format(path: str | Path, fmt: str | None) -> str:
    value = (fmt or "auto").strip().lower()
    if value != "auto":
        if value not in ("csv", "json"):
            raise ValueError("format must be auto, csv or json")
        return value
    suffix = Path(path).suffix.lower()
    if suffix == ".json":
        return "json"
    if suffix == ".csv":
        return "csv"
    raise ValueError(
        "cannot infer the format from the file extension; pass --format csv|json"
    )


def _read_records(path: str | Path, fmt: str | None) -> list[dict[str, Any]]:
    source = Path(path)
    try:
        text = source.read_text(encoding="utf-8-sig")
    except OSError as exc:
        raise OSError(f"cannot read {source}: {exc}") from exc
    chosen = _resolve_format(source, fmt)
    if chosen == "json":
        try:
            data = json.loads(text)
        except ValueError as exc:
            raise ValueError(f"{source} is not valid JSON: {exc}") from exc
        if isinstance(data, dict):
            data = data.get("targets")
        if not isinstance(data, list):
            raise ValueError(
                "JSON import must be an array of objects or {\"targets\": [...]}"
            )
        records: list[dict[str, Any]] = []
        for item in data:
            if not isinstance(item, dict):
                raise ValueError("every JSON import entry must be an object")
            records.append(dict(item))
        return records
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError(f"{source} has no CSV header")
    headers = [str(name).strip().lower() for name in reader.fieldnames]
    if "host" not in headers:
        raise ValueError("CSV import requires a 'host' column")
    records = []
    for raw in reader:
        records.append(
            {
                str(key).strip().lower(): value
                for key, value in raw.items()
                if key is not None
            }
        )
    return records


def import_targets(
    path: str | Path,
    *,
    fmt: str | None = "auto",
    actor: str = "cli",
) -> dict[str, Any]:
    """Upsert inventory rows from a CSV/JSON file.

    Existing hosts are updated with the non-empty fields in the record; new
    hosts are created with sensible defaults.  Invalid rows are reported and
    skipped rather than aborting the whole import.
    """
    records = _read_records(path, fmt)
    imported = updated = skipped = 0
    errors: list[str] = []
    session = _session()
    try:
        for index, record in enumerate(records, start=1):
            try:
                raw_host = record.get("host")
                if raw_host is None:
                    raise ValueError("missing 'host' value")
                host = normalise_host(raw_host)
                fields = _clean_fields(record, creating=False)
                row: Any = (
                    session.query(Target).filter(Target.host == host).first()
                )
                now = _now()
                if row is None:
                    row = Target(
                        host=host,
                        created_at=now,
                        updated_at=now,
                        **fields,
                    )
                    row.name = row.name or host
                    row.ip = row.ip if row.ip is not None else None
                    row.description = row.description or ""
                    row.tags = row.tags or ""
                    row.criticality = row.criticality or "info"
                    row.status = row.status or "active"
                    session.add(row)
                    session.flush()
                    imported += 1
                else:
                    for key, value in fields.items():
                        setattr(row, key, value)
                    if not getattr(row, "name", ""):
                        row.name = host
                    row.updated_at = now
                    updated += 1
            except (TypeError, ValueError) as exc:
                skipped += 1
                errors.append(f"row {index}: {exc}")
        session.commit()
    finally:
        session.close()
    _audit(
        actor,
        "target.import",
        f"source={Path(path).name} imported={imported} updated={updated} "
        f"skipped={skipped}",
    )
    return {
        "imported": imported,
        "updated": updated,
        "skipped": skipped,
        "errors": errors[:50],
    }


def export_targets(
    path: str | Path,
    *,
    fmt: str | None = "auto",
    actor: str = "cli",
) -> dict[str, Any]:
    """Write the inventory (without rollup stats) to CSV or JSON."""
    destination = Path(path)
    chosen = _resolve_format(destination, fmt)
    rows = list_targets(limit=100000)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if chosen == "json":
        payload = [
            {
                "host": row["host"],
                "name": row["name"],
                "ip": row["ip"],
                "description": row["description"],
                "tags": row["tags"],
                "criticality": row["criticality"],
                "status": row["status"],
                "owner": row["owner"],
            }
            for row in rows
        ]
        destination.write_text(
            json.dumps(payload, indent=2) + "\n", encoding="utf-8"
        )
    else:
        with destination.open("w", encoding="utf-8", newline="") as handle:
            writer = csv.DictWriter(
                handle,
                fieldnames=[
                    "host",
                    "name",
                    "ip",
                    "description",
                    "tags",
                    "criticality",
                    "status",
                    "owner",
                ],
            )
            writer.writeheader()
            for row in rows:
                writer.writerow(
                    {
                        "host": row["host"],
                        "name": row["name"],
                        "ip": row["ip"],
                        "description": row["description"],
                        "tags": ",".join(row["tags"]),
                        "criticality": row["criticality"],
                        "status": row["status"],
                        "owner": row["owner"],
                    }
                )
    _audit(
        actor,
        "target.export",
        f"path={destination.name} format={chosen} count={len(rows)}",
    )
    return {"path": str(destination), "format": chosen, "count": len(rows)}


__all__ = [
    "MAX_DESCRIPTION",
    "MAX_TAGS",
    "OPEN_FINDING_STATUSES",
    "TARGET_CRITICALITIES",
    "TARGET_STATUSES",
    "add_target",
    "count_targets",
    "delete_target",
    "export_targets",
    "find_target",
    "get_target",
    "import_targets",
    "list_targets",
    "normalise_host",
    "normalise_tags",
    "parse_tags",
    "update_target",
    "validate_criticality",
    "validate_target_status",
]
