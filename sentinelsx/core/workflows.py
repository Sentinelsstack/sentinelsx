"""Persisted workflow execution and recurring schedules (schema v8).

The workflow engine lives in :mod:`sentinelsx.modules.automation.workflow`;
this module adds the product-level pieces around it:

* one run-ledger entry per workflow execution (``module="workflow"``)
* a database-backed schedule table, so schedules survive restarts
* audited create/update/delete/run operations
* a small, testable API shared by the CLI, the web console and APScheduler

Schedules store a snapshot of the validated workflow.  Editing a profile later
therefore does not silently change what an existing schedule executes.
"""

from __future__ import annotations

import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any

from . import database
from .database import WorkflowSchedule

#: Trigger kinds accepted by :func:`create_schedule`.
TRIGGER_TYPES = ("daily", "interval")

#: A safe schedule name (also used as a stable APScheduler job suffix).
SCHEDULE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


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
    """Best-effort audit helper (never breaks a completed operation)."""
    try:
        from .audit import log_event

        log_event(user=actor, action=action, details=details)
    except Exception:  # noqa: BLE001 - auditing is best effort
        pass


def _workflow_target(workflow: Any) -> str:
    """Best-effort target label for the workflow run ledger row."""
    for step in getattr(workflow, "steps", []):
        target = str((step.params or {}).get("target") or "").strip()
        if target:
            return target[:255]
    return str(getattr(workflow, "name", "workflow"))[:255]


def enforce_workflow_scope(workflow: Any, scope: str | None) -> None:
    """Refuse a workflow when any target-taking step is outside *scope*.

    Scope is checked up front, before a single probe runs, so a profile cannot
    scan an authorised host and then pivot to an out-of-scope one.
    """
    if not scope:
        return
    from .scope import enforce_scope

    for step in getattr(workflow, "steps", []):
        target = str((step.params or {}).get("target") or "").strip()
        if target:
            enforce_scope(scope, target)


def run_workflow(
    workflow: Any,
    *,
    persist: bool | None = None,
    target: str | None = None,
    scope: str | None = None,
    actor: str = "cli",
    source: str = "cli",
    schedule_id: int | None = None,
) -> dict[str, Any]:
    """Validate and execute *workflow*, recording one run in the run ledger.

    Args:
        workflow: A ``modules.automation.Workflow`` instance.
        persist: Force finding persistence on/off; ``None`` honours each step.
        target: Optional target override applied to every target-bearing step.
        scope: Optional engagement scope YAML; every target-taking step must
            be authorised before the workflow starts.
        actor: Audit actor (username, ``web`` or ``scheduler``).
        source: ``cli``, ``web`` or ``schedule`` (stored in run options).
        schedule_id: The schedule that triggered the run, when applicable.

    Returns:
        A JSON-serialisable summary (never the full scan context).

    Raises:
        ValueError: The workflow is invalid.
        Exception: A step failed and was not marked ``continue_on_error``.
    """
    from ..modules.automation.workflow import apply_target, validate_workflow
    from .runs import finish_run, record_run

    if target is not None:
        workflow = apply_target(workflow, target)
    errors = validate_workflow(workflow)
    if errors:
        raise ValueError("invalid workflow: " + "; ".join(errors))
    enforce_workflow_scope(workflow, scope)

    label = _workflow_target(workflow)
    started = _now()
    run_id: int | None = None
    try:
        run_id = record_run(
            module="workflow",
            target=label,
            status="running",
            options={
                "workflow": workflow.name,
                "source": source,
                "schedule_id": schedule_id,
                "steps": [step.type for step in workflow.steps],
                "persist": persist,
            },
            started_at=started,
        )
    except Exception:  # noqa: BLE001 - the workflow may still run without metadata
        run_id = None

    try:
        context = workflow.run(persist=persist)
    except Exception as exc:
        message = f"{type(exc).__name__}: {exc}"
        if run_id is not None:
            try:
                finish_run(run_id, status="failed", error=message)
            except Exception:  # noqa: BLE001
                pass
        _audit(
            actor,
            "workflow.run",
            (
                f"name={workflow.name} run={run_id or '-'} status=failed "
                f"source={source}"
                + (f" schedule={schedule_id}" if schedule_id else "")
                + f" error={message[:300]}"
            ),
        )
        raise

    persistence = list(context.get("persistence") or [])
    saved = sum(max(0, int(item.get("saved", 0))) for item in persistence)
    finished = _now()
    if run_id is not None:
        try:
            finish_run(run_id, status="finished")
        except Exception:  # noqa: BLE001
            pass
    _audit(
        actor,
        "workflow.run",
        (
            f"name={workflow.name} run={run_id or '-'} status=finished "
            f"steps={len(workflow.steps)} findings={saved} source={source}"
            + (f" schedule={schedule_id}" if schedule_id else "")
        ),
    )
    return {
        "run_id": run_id,
        "name": workflow.name,
        "target": label,
        "status": "finished",
        "source": source,
        "schedule_id": schedule_id,
        "started_at": _iso(started),
        "finished_at": _iso(finished),
        "steps": [
            {"type": step.type, "key": step.store_key()} for step in workflow.steps
        ],
        "errors": list(context.get("errors") or []),
        "persistence": persistence,
        "findings_saved": saved,
    }


# -- schedule validation -------------------------------------------------------


def validate_trigger(
    trigger_type: str,
    *,
    hour: int | None = None,
    minute: int | None = None,
    interval_minutes: int | None = None,
) -> dict[str, Any]:
    """Validate and normalise a schedule trigger.

    Raises:
        ValueError: For an unknown kind or out-of-range values.
    """
    kind = (trigger_type or "").strip().lower()
    if kind not in TRIGGER_TYPES:
        raise ValueError(
            f"trigger_type must be one of {', '.join(TRIGGER_TYPES)}"
        )
    if kind == "daily":
        if hour is None or minute is None:
            raise ValueError("daily schedules require hour and minute")
        hour, minute = int(hour), int(minute)
        if not 0 <= hour <= 23:
            raise ValueError("hour must be between 0 and 23")
        if not 0 <= minute <= 59:
            raise ValueError("minute must be between 0 and 59")
        return {
            "trigger_type": "daily",
            "hour": hour,
            "minute": minute,
            "interval_minutes": None,
        }
    if interval_minutes is None:
        raise ValueError("interval schedules require interval_minutes")
    minutes = int(interval_minutes)
    if not 1 <= minutes <= 10080:
        raise ValueError("interval_minutes must be between 1 and 10080")
    return {
        "trigger_type": "interval",
        "hour": None,
        "minute": None,
        "interval_minutes": minutes,
    }


def validate_schedule_name(name: str) -> str:
    """Return a safe, non-empty schedule name or raise ``ValueError``."""
    value = str(name or "").strip()
    if not value:
        raise ValueError("schedule name must not be empty")
    if not SCHEDULE_NAME_RE.fullmatch(value):
        raise ValueError(
            "schedule name must start with a letter/digit and contain only "
            "letters, digits, '.', '_' or '-' (max 64 characters)"
        )
    return value


def _trigger_label(row: WorkflowSchedule) -> str:
    if (row.trigger_type or "").lower() == "interval":
        return f"every {int(row.interval_minutes or 0)} minute(s)"
    return f"daily at {int(row.hour or 0):02d}:{int(row.minute or 0):02d}"


def _next_run(row: WorkflowSchedule, now: datetime | None = None) -> str | None:
    """Approximate the next fire time for display (APScheduler is authoritative)."""
    if not row.enabled:
        return None
    current = (now or _now()).astimezone()
    if (row.trigger_type or "").lower() == "daily":
        candidate = current.replace(
            hour=int(row.hour or 0),
            minute=int(row.minute or 0),
            second=0,
            microsecond=0,
        )
        if candidate <= current:
            candidate += timedelta(days=1)
        return candidate.isoformat()
    minutes = max(1, int(row.interval_minutes or 1))
    base = row.last_run_at or row.updated_at or row.created_at
    if base is not None:
        if base.tzinfo is None:
            base = base.replace(tzinfo=timezone.utc)
        candidate = base.astimezone() + timedelta(minutes=minutes)
        if candidate > current:
            return candidate.isoformat()
    return (current + timedelta(minutes=minutes)).isoformat()


def schedule_to_dict(row: WorkflowSchedule) -> dict[str, Any]:
    """JSON-serialisable schedule metadata (never stores secrets)."""
    return {
        "id": int(row.id),
        "name": row.name,
        "profile": row.profile,
        "target": row.target or "",
        "scope": row.scope or "",
        "trigger_type": row.trigger_type,
        "hour": row.hour,
        "minute": row.minute,
        "interval_minutes": row.interval_minutes,
        "trigger": _trigger_label(row),
        "persist": bool(row.persist),
        "enabled": bool(row.enabled),
        "created_by": row.created_by,
        "created_at": _iso(row.created_at),
        "updated_at": _iso(row.updated_at),
        "last_run_at": _iso(row.last_run_at),
        "last_run_id": row.last_run_id,
        "last_status": row.last_status or "",
        "last_error": row.last_error or "",
        "next_run": _next_run(row),
    }


# -- schedule CRUD -------------------------------------------------------------


def create_schedule(
    name: str,
    workflow: Any,
    *,
    trigger_type: str = "daily",
    hour: int | None = None,
    minute: int | None = None,
    interval_minutes: int | None = None,
    target: str | None = None,
    scope: str | None = None,
    persist: bool = True,
    enabled: bool = True,
    created_by: int | None = None,
    actor: str = "cli",
) -> dict[str, Any]:
    """Persist a validated workflow schedule and return its metadata."""
    from ..modules.automation.workflow import apply_target, validate_workflow

    safe_name = validate_schedule_name(name)
    trigger = validate_trigger(
        trigger_type,
        hour=hour,
        minute=minute,
        interval_minutes=interval_minutes,
    )
    target_label = str(target or "").strip()[:255]
    if target is not None and not target_label:
        raise ValueError("target must not be blank")
    if target_label:
        workflow = apply_target(workflow, target_label)
    errors = validate_workflow(workflow)
    if errors:
        raise ValueError("invalid workflow: " + "; ".join(errors))
    scope_label = str(scope or "").strip()[:255]
    enforce_workflow_scope(workflow, scope_label or None)
    session = _session()
    try:
        if (
            session.query(WorkflowSchedule)
            .filter(WorkflowSchedule.name == safe_name)
            .first()
            is not None
        ):
            raise ValueError(f"a schedule named {safe_name!r} already exists")
        now = _now()
        row = WorkflowSchedule(
            name=safe_name,
            profile=str(workflow.name)[:128],
            workflow_json=json.dumps(workflow.to_dict(), default=str),
            target=target_label,
            scope=scope_label,
            persist=bool(persist),
            enabled=bool(enabled),
            created_by=created_by,
            created_at=now,
            updated_at=now,
            **trigger,
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        payload = schedule_to_dict(row)
    finally:
        session.close()
    _audit(
        actor,
        "workflow.schedule.create",
        (
            f"id={payload['id']} name={safe_name} profile={payload['profile']} "
            f"trigger={payload['trigger']} target={target_label or '-'} "
            f"persist={bool(persist)} enabled={bool(enabled)}"
        ),
    )
    return payload


def list_schedules(*, enabled_only: bool = False) -> list[dict[str, Any]]:
    """Return all schedules ordered by name (optionally enabled only)."""
    session = _session()
    try:
        query = session.query(WorkflowSchedule).order_by(WorkflowSchedule.name)
        if enabled_only:
            query = query.filter(WorkflowSchedule.enabled.is_(True))
        return [schedule_to_dict(row) for row in query.all()]
    finally:
        session.close()


def get_schedule(schedule_id: int) -> dict[str, Any] | None:
    """Return one schedule by id, or ``None``."""
    session = _session()
    try:
        row = session.get(WorkflowSchedule, int(schedule_id))
        return schedule_to_dict(row) if row is not None else None
    finally:
        session.close()


def _row(session: Any, schedule_id: int) -> Any:
    return session.get(WorkflowSchedule, int(schedule_id))


def set_schedule_enabled(
    schedule_id: int, enabled: bool, *, actor: str = "cli"
) -> dict[str, Any]:
    """Enable or pause a schedule."""
    session = _session()
    try:
        row = _row(session, schedule_id)
        if row is None:
            raise LookupError(f"no schedule with id {schedule_id}")
        row.enabled = bool(enabled)
        row.updated_at = _now()
        session.commit()
        session.refresh(row)
        payload = schedule_to_dict(row)
    finally:
        session.close()
    _audit(
        actor,
        "workflow.schedule.update",
        f"id={schedule_id} enabled={bool(enabled)}",
    )
    return payload


def delete_schedule(schedule_id: int, *, actor: str = "cli") -> bool:
    """Delete a schedule. Returns ``False`` when the id does not exist."""
    session = _session()
    try:
        row = _row(session, schedule_id)
        if row is None:
            return False
        name = row.name
        session.delete(row)
        session.commit()
    finally:
        session.close()
    _audit(actor, "workflow.schedule.delete", f"id={schedule_id} name={name}")
    return True


def update_schedule_run(
    schedule_id: int,
    *,
    run_id: int | None,
    status: str,
    error: str = "",
) -> None:
    """Record the outcome of a scheduled/triggered run on its schedule row."""
    session = _session()
    try:
        row = _row(session, schedule_id)
        if row is None:
            return
        row.last_run_at = _now()
        row.last_run_id = run_id
        row.last_status = str(status)[:16]
        row.last_error = str(error)[:1000]
        row.updated_at = _now()
        session.commit()
    finally:
        session.close()


def load_schedule_workflow(schedule: dict[str, Any]) -> Any:
    """Load a schedule's workflow snapshot (falling back to its profile)."""
    from ..modules.automation.workflow import PROFILES_DIR, Workflow

    encoded = ""
    session = _session()
    try:
        row = _row(session, int(schedule["id"]))
        if row is not None:
            encoded = row.workflow_json or ""
    finally:
        session.close()
    if encoded:
        try:
            data = json.loads(encoded)
            if isinstance(data, dict):
                return Workflow.from_dict(data)
        except (TypeError, ValueError):
            pass
    profile = str(schedule.get("profile") or "")
    path = PROFILES_DIR / f"{profile}.yaml"
    if not path.exists():
        raise FileNotFoundError(
            f"workflow profile {profile!r} no longer exists and the schedule "
            "has no valid snapshot"
        )
    return Workflow.load(path)


def run_schedule(
    schedule_id: int,
    *,
    actor: str = "scheduler",
    persist: bool | None = None,
) -> dict[str, Any]:
    """Load and execute a schedule, recording the outcome on its row.

    Failures are written to ``last_status``/``last_error`` before being
    re-raised, so a silent scheduler thread never hides a broken profile.
    """
    schedule = get_schedule(schedule_id)
    if schedule is None:
        raise LookupError(f"no schedule with id {schedule_id}")
    workflow = load_schedule_workflow(schedule)
    effective_persist = bool(schedule["persist"]) if persist is None else bool(persist)
    target = str(schedule.get("target") or "").strip() or None
    scope = str(schedule.get("scope") or "").strip() or None
    try:
        result = run_workflow(
            workflow,
            persist=effective_persist,
            target=target,
            scope=scope,
            actor=actor,
            source="schedule",
            schedule_id=schedule_id,
        )
    except Exception as exc:
        update_schedule_run(
            schedule_id,
            run_id=None,
            status="failed",
            error=f"{type(exc).__name__}: {exc}",
        )
        raise
    update_schedule_run(
        schedule_id,
        run_id=result.get("run_id"),
        status="finished",
    )
    return result


__all__ = [
    "SCHEDULE_NAME_RE",
    "TRIGGER_TYPES",
    "create_schedule",
    "delete_schedule",
    "enforce_workflow_scope",
    "get_schedule",
    "list_schedules",
    "load_schedule_workflow",
    "run_schedule",
    "run_workflow",
    "schedule_to_dict",
    "set_schedule_enabled",
    "update_schedule_run",
    "validate_schedule_name",
    "validate_trigger",
]
