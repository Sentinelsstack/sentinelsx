"""Scheduling for SentinelsX workflows.

The :class:`Scheduler` wraps APScheduler's background scheduler so workflows
can be run on a recurring schedule (e.g. daily at 02:00) inside the same
process. Jobs execute the workflow in a worker thread and keep their result
until the next run.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

from .workflow import Workflow

#: Default coalescing / misfire behaviour for scheduled workflow jobs.
_MAX_INSTANCES = 1

_LOGGER = logging.getLogger(__name__)


class Scheduler:
    """Schedule and manage recurring :class:`Workflow` runs.

    Example::

        sched = Scheduler()
        sched.start()
        job_id = sched.add_daily(workflow, hour=2, minute=0)
        print(sched.list_jobs())
        sched.shutdown()
    """

    def __init__(self) -> None:
        self._scheduler: Any = None
        self._jobs: dict[str, str] = {}  # job id -> next run summary

    # -- lifecycle ---------------------------------------------------------

    def start(self) -> None:
        """Start the background scheduler (idempotent)."""
        if self._scheduler is not None:
            return
        from apscheduler.schedulers.background import BackgroundScheduler

        self._scheduler = BackgroundScheduler()
        self._scheduler.start()

    def shutdown(self) -> None:
        """Stop the scheduler and its worker threads."""
        if self._scheduler is not None:
            self._scheduler.shutdown(wait=False)
            self._scheduler = None

    # -- job management ----------------------------------------------------

    def add_daily(
        self,
        workflow: Workflow,
        hour: int,
        minute: int = 0,
        job_id: str | None = None,
    ) -> str:
        """Schedule *workflow* to run every day at *hour*:*minute*.

        Args:
            workflow: The workflow to run.
            hour: Hour of day (0-23).
            minute: Minute of hour (0-59).
            job_id: Optional identifier (auto-generated otherwise).

        Returns:
            The job id.
        """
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
        )
        self._jobs[job_id] = self._next_run_summary(job_id)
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
        )
        self._jobs[job_id] = self._next_run_summary(job_id)
        return job_id

    def remove_job(self, job_id: str) -> bool:
        """Remove a scheduled job; returns ``True`` if it existed."""
        if self._scheduler is None:
            return False
        try:
            self._scheduler.remove_job(job_id)
            self._jobs.pop(job_id, None)
            return True
        except Exception as exc:  # noqa: BLE001 - JobLookupError and friends
            _LOGGER.debug("Failed to remove job %s: %s", job_id, exc)
            return False

    def list_jobs(self) -> list[dict[str, Any]]:
        """Return metadata for all scheduled workflow jobs."""
        if self._scheduler is None:
            return []
        jobs = []
        for job in self._scheduler.get_jobs():
            jobs.append(
                {
                    "id": job.id,
                    "workflow": str(job.args[0].name) if job.args else "?",
                    "trigger": str(job.trigger),
                    "next_run": _fmt(job.next_run_time),
                }
            )
        return jobs

    # -- internals ---------------------------------------------------------

    def _next_run_summary(self, job_id: str) -> str:
        if self._scheduler is None:
            return ""
        try:
            return _fmt(self._scheduler.get_job(job_id).next_run_time)
        except Exception as exc:  # noqa: BLE001
            _LOGGER.debug("Failed to get next run for job %s: %s", job_id, exc)
            return ""


def _run_workflow_job(workflow: Workflow) -> None:
    """Execute a workflow inside the scheduler's worker thread."""
    try:
        workflow.run()
    except Exception as exc:  # noqa: BLE001 - a failed run must not kill the scheduler
        _LOGGER.error("Workflow %s failed: %s", workflow.name, exc)


def _fmt(dt: datetime | None) -> str:
    return dt.isoformat() if dt else ""


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    wf = Workflow(name="demo", steps=[])
    sched = Scheduler()
    jid = sched.add_daily(wf, hour=2, minute=0)
    print("job:", jid)
    print("jobs:", sched.list_jobs())
    sched.remove_job(jid)
    print("after remove:", sched.list_jobs())
    sched.shutdown()
