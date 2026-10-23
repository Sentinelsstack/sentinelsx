"""Automation facade for SentinelsX.

The :class:`AutomationManager` combines workflow execution
(:mod:`sentinelsx.modules.automation.workflow`) and scheduling
(:mod:`sentinelsx.modules.automation.scheduler`) behind one interface.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .scheduler import Scheduler
from .workflow import (
    PERSISTABLE_STEPS,
    PROFILES_DIR,
    Step,
    Workflow,
    apply_target,
    default_full_assessment,
    list_profiles,
    validate_workflow,
)


class AutomationManager:
    """Run and schedule SentinelsX workflows.

    Example::

        am = AutomationManager()
        wf = am.full_assessment("example.com")
        context = am.run(wf)
        job_id = am.schedule_daily(wf, hour=2)
    """

    def __init__(self) -> None:
        self.scheduler = Scheduler()

    # -- workflow construction ---------------------------------------------

    def full_assessment(self, target: str, ports: str = "1-1000") -> Workflow:
        """Return the built-in recon -> scan -> defensive -> report workflow."""
        return default_full_assessment(target, ports)

    def load_profile(self, name: str) -> Workflow:
        """Load a workflow profile by name from ``data/profiles/``."""
        path = Path(name)
        if not path.exists():
            path = PROFILES_DIR / f"{name}.yaml"
        if not path.exists():
            raise FileNotFoundError(
                f"profile {name!r} not found (looked in {PROFILES_DIR})"
            )
        return Workflow.load(path)

    def create(self, name: str) -> Workflow:
        """Create an empty named workflow."""
        return Workflow(name=name)

    def save_profile(self, workflow: Workflow, name: str | None = None) -> str:
        """Persist *workflow* to ``data/profiles/`` and return the path."""
        filename = name or workflow.name
        return workflow.save(PROFILES_DIR / f"{filename}.yaml")

    # -- execution ---------------------------------------------------------

    def run(
        self,
        workflow: Workflow,
        context: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Execute *workflow* and return the populated context."""
        return workflow.run(context)

    # -- scheduling --------------------------------------------------------

    def schedule_daily(
        self,
        workflow: Workflow,
        hour: int,
        minute: int = 0,
        job_id: str | None = None,
    ) -> str:
        """Schedule *workflow* to run daily at *hour*:*minute*."""
        return self.scheduler.add_daily(workflow, hour, minute, job_id)

    def schedule_interval(
        self,
        workflow: Workflow,
        minutes: int = 60,
        job_id: str | None = None,
    ) -> str:
        """Schedule *workflow* to run every *minutes* minutes."""
        return self.scheduler.add_interval(workflow, minutes, job_id)

    def unschedule(self, job_id: str) -> bool:
        """Remove a scheduled job."""
        return self.scheduler.remove_job(job_id)

    def scheduled_jobs(self) -> list[dict[str, Any]]:
        """List all scheduled jobs."""
        return self.scheduler.list_jobs()

    def shutdown(self) -> None:
        """Stop the scheduler."""
        self.scheduler.shutdown()


__all__ = [
    "PERSISTABLE_STEPS",
    "PROFILES_DIR",
    "AutomationManager",
    "Scheduler",
    "Step",
    "Workflow",
    "apply_target",
    "default_full_assessment",
    "list_profiles",
    "validate_workflow",
]
