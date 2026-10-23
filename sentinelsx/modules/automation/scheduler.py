"""Scheduling for SentinelsX workflows.

The scheduler is intentionally a thin adapter around APScheduler:

* persisted schedule rows (:mod:`sentinelsx.core.workflows`) are the source of
  truth and are reloaded on every process start;
* a job executes the stored workflow snapshot, records a run-ledger entry and
  updates the schedule row with success/failure metadata;
* one process may host the scheduler (``sentinelsx schedule daemon`` or the web
  console).  Starting it twice is harmless.

The legacy in-memory ``add_daily``/``add_interval`` helpers remain for callers
that construct a :class:`Workflow` directly.
"""

from __future__ import annotations

import logging
import threading
from datetime import datetime
from typing import Any

from .workflow import Workflow

#: Default coalescing / misfire behaviour for scheduled workflow jobs.
_MAX_INSTANCES = 1
_MISFIRE_GRACE_SECONDS = 300

_LOGGER = logging.getLogger(__name__)


class Scheduler:
    """Schedule and manage recurring workflow runs.

    Example::

        sched = Scheduler()
        sched.start()
        print(sched.list_jobs())
        sched.shutdown()
    """

    def __init__(self, *, load_schedules: bool = True) -> None:
        self._scheduler: Any = None
        self._load_schedules = bool(load_schedules)
        self._lock = threading.RLock()

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        """Start the background scheduler and load enabled schedules."""
        with self._lock:
            if self._scheduler is not None:
                return
            from apscheduler.schedulers.background import BackgroundScheduler

            self._scheduler = BackgroundScheduler()
            self._scheduler.start()
        if self._load_schedules:
            self.reload()

    def shutdown(self) -> None:
        """Stop the scheduler and its worker threads."""
        with self._lock:
            if self._scheduler is not None:
                self._scheduler.shutdown(wait=False)
                self._scheduler = None

    @property
    def running(self) -> bool:
        """Whether the background scheduler has been started."""
        return self._scheduler is not None

    # -- persisted schedules ----------------------------------------------

    def reload(self) -> int:
        """Rebuild every persisted schedule job; return the number loaded."""
        if self._scheduler is None:
            return 0
        from ...core.workflows import list_schedules

        try:
            schedules = list_schedules(enabled_only=True)
        except Exception as exc:  # noqa: BLE001 - a broken DB must not kill startup
            _LOGGER.error("Could not load workflow schedules: %s", exc)
            return 0
        with self._lock:
            for job in self._scheduler.get_jobs():
                if str(job.id).startswith("schedule-"):
                    try:
                        self._scheduler.remove_job(job.id)
                    except Exception:  # noqa: BLE001 - job may have just fired
                        pass
            loaded = 0
            for schedule in schedules:
                if self._register_schedule(schedule):
                    loaded += 1
        return loaded

    def sync_schedule(self, schedule_id: int) -> bool:
        """Add/replace one persisted schedule after create or update."""
        if self._scheduler is None:
            return False
        from ...core.workflows import get_schedule

        schedule = get_schedule(int(schedule_id))
        if schedule is None or not schedule["enabled"]:
            self.remove_schedule(schedule_id)
            return False
        with self._lock:
            return self._register_schedule(schedule)

    def remove_schedule(self, schedule_id: int) -> bool:
        """Remove one persisted schedule job (does not delete the row)."""
        if self._scheduler is None:
            return False
        job_id = f"schedule-{int(schedule_id)}"
        with self._lock:
            try:
                self._scheduler.remove_job(job_id)
                return True
            except Exception:  # noqa: BLE001 - JobLookupError and friends
                return False

    def _register_schedule(self, schedule: dict[str, Any]) -> bool:
        if self._scheduler is None:
            return False
        try:
            from apscheduler.triggers.cron import CronTrigger
            from apscheduler.triggers.interval import IntervalTrigger

            if schedule["trigger_type"] == "interval":
                trigger = IntervalTrigger(
                    minutes=int(schedule["interval_minutes"] or 1)
                )
            else:
                trigger = CronTrigger(
                    hour=int(schedule["hour"] or 0),
                    minute=int(schedule["minute"] or 0),
                )
            self._scheduler.add_job(
                _run_schedule_job,
                trigger=trigger,
                args=[int(schedule["id"])],
                id=f"schedule-{int(schedule['id'])}",
                replace_existing=True,
                max_instances=_MAX_INSTANCES,
                coalesce=True,
                misfire_grace_time=_MISFIRE_GRACE_SECONDS,
            )
            return True
        except Exception as exc:  # noqa: BLE001 - one bad row must not stop reload
            _LOGGER.error(
                "Could not schedule %s: %s", schedule.get("name"), exc
            )
            return False

    def run_now(self, schedule_id: int) -> dict[str, Any]:
        """Execute a persisted schedule immediately (outside its trigger)."""
        from ...core.workflows import run_schedule

        return run_schedule(int(schedule_id), actor="scheduler")

    # -- legacy in-memory jobs --------------------------------------------

    def add_daily(
        self,
        workflow: Workflow,
        hour: int,
        minute: int = 0,
        job_id: str | None = None,
    ) -> str:
        """Schedule *workflow* to run every day at *hour*:*minute*."""
        self.start()
        job_id = job_id or f"wf-{workflow.name}-{hour:02d}{minute:02d}"
        self._scheduler.add_job(
            _run_workflow_job,
            "cron",
            args=[workflow],
            hour=hour,
            minute=minute,
            id=job_id,
            replace_existing=True,
            max_instances=_MAX_INSTANCES,
            coalesce=True,
            misfire_grace_time=_MISFIRE_GRACE_SECONDS,
        )
        return job_id

    def add_interval(
        self,
        workflow: Workflow,
        minutes: int = 60,
        job_id: str | None = None,
    ) -> str:
        """Schedule *workflow* to run every *minutes* minutes."""
        self.start()
        job_id = job_id or f"wf-{workflow.name}-interval"
        self._scheduler.add_job(
            _run_workflow_job,
            "interval",
            args=[workflow],
            minutes=minutes,
            id=job_id,
            replace_existing=True,
            max_instances=_MAX_INSTANCES,
            coalesce=True,
            misfire_grace_time=_MISFIRE_GRACE_SECONDS,
        )
        return job_id

    def remove_job(self, job_id: str) -> bool:
        """Remove an in-memory job; returns ``True`` if it existed."""
        if self._scheduler is None:
            return False
        try:
            self._scheduler.remove_job(job_id)
            return True
        except Exception as exc:  # noqa: BLE001 - JobLookupError and friends
            _LOGGER.debug("Failed to remove job %s: %s", job_id, exc)
            return False

    def list_jobs(self) -> list[dict[str, Any]]:
        """Return metadata for every scheduled workflow job."""
        if self._scheduler is None:
            return []
        jobs = []
        for job in self._scheduler.get_jobs():
            if str(job.id).startswith("schedule-"):
                continue
            jobs.append(
                {
                    "id": job.id,
                    "workflow": str(job.args[0].name) if job.args else "?",
                    "trigger": str(job.trigger),
                    "next_run": _fmt(job.next_run_time),
                    "source": "memory",
                }
            )
        try:
            from ...core.workflows import list_schedules

            for schedule in list_schedules():
                job = self._scheduler.get_job(f"schedule-{schedule['id']}")
                jobs.append(
                    {
                        **schedule,
                        "id": f"schedule-{schedule['id']}",
                        "workflow": schedule["profile"],
                        "source": "database",
                        "next_run": (
                            _fmt(job.next_run_time)
                            if job is not None
                            else schedule.get("next_run")
                        ),
                    }
                )
        except Exception as exc:  # noqa: BLE001 - listing is best effort
            _LOGGER.debug("Could not list persisted schedules: %s", exc)
        return jobs


def _run_schedule_job(schedule_id: int) -> None:
    """Execute one persisted schedule inside APScheduler's worker thread."""
    from ...core.workflows import run_schedule

    try:
        result = run_schedule(int(schedule_id), actor="scheduler")
        _LOGGER.info(
            "Scheduled workflow %s finished (run %s)",
            schedule_id,
            result.get("run_id"),
        )
    except Exception as exc:  # noqa: BLE001 - a failed run must not kill the scheduler
        _LOGGER.error("Scheduled workflow %s failed: %s", schedule_id, exc)


def _run_workflow_job(workflow: Workflow) -> None:
    """Execute a legacy in-memory workflow."""
    try:
        workflow.run()
    except Exception as exc:  # noqa: BLE001 - a failed run must not kill the scheduler
        _LOGGER.error("Workflow %s failed: %s", workflow.name, exc)


def _fmt(dt: datetime | None) -> str:
    return dt.isoformat() if dt else ""


__all__ = ["Scheduler"]
