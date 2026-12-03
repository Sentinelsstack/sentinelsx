"""Background job engine for the SentinelsX web GUI.

Long-running scans/exploits cannot block the HTTP worker, so every GUI
action can optionally run as a *job*:

* submitted via ``POST /api/jobs`` and executed on a small ThreadPool
* stdout/stderr are captured **live** into the job record (the GUI polls
  ``GET /api/jobs/<id>`` and displays output as it arrives)
* finished jobs keep their exit code; a job can be cancelled before or
  during execution by ``POST /api/jobs/<id>/cancel`` (a queued job is
  removed from the pool before it starts; a running job aborts
  cooperatively at the next output chunk)
* history eviction only drops *finished* jobs, so a live job can never be
  silently forgotten (and start returning 404 in the UI)

Only the whitelisted CLI commands (see :mod:`._runner`) are accepted -
jobs are a scheduling layer, not a new execution path. Job history lives
in memory (capped) and is intentionally not persisted.
"""

from __future__ import annotations

import threading
import time
import uuid
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
from typing import Any

#: Worker pool size - heavy scans and listener sessions should not pile up.
WORKERS = 2

#: Number of finished jobs kept in history.
MAX_HISTORY = 200

#: Cap on captured output lines per job (protects memory long sessions).
MAX_OUTPUT_LINES = 5000

#: States a job can be in.
FINISHED_STATES = ("finished", "failed", "cancelled")


class _Cancelled(Exception):
    """Raised inside a job when the user cancels it mid-run."""


class Job:
    """One queued/running/finished CLI invocation with captured output."""

    __slots__ = (
        "id",
        "command",
        "argv",
        "status",
        "exit_code",
        "error",
        "created_at",
        "started_at",
        "finished_at",
        "output",
        "_lock",
        "_cancel_requested",
        "_future",
    )

    def __init__(self, command: str, argv: list[str]) -> None:
        self.id = uuid.uuid4().hex[:12]
        self.command = command
        self.argv = list(argv)
        self.status = "queued"
        self.exit_code: int | None = None
        self.error = ""
        self.created_at = time.time()
        self.started_at: float | None = None
        self.finished_at: float | None = None
        self.output: list[str] = []
        self._lock = threading.Lock()
        self._cancel_requested = False
        #: Pool future, so a queued job can be cancelled before it starts.
        self._future: Any = None

    # -- lifecycle ----------------------------------------------------------

    def append_output(self, text: str) -> None:
        """Capture a chunk of process output (capped, thread-safe)."""
        if self._cancel_requested:
            raise _Cancelled()
        text = text.strip("\n")
        if not text:
            return
        with self._lock:
            if len(self.output) < MAX_OUTPUT_LINES:
                self.output.extend(text.splitlines())
        # cooperative abort *after* storing the chunk: a cancelled running job
        # stops at the next output boundary rather than mid-write
        if self._cancel_requested:
            raise _Cancelled()

    def mark_started(self) -> None:
        self.started_at = time.time()
        self.status = "running"

    def mark_finished(self, exit_code: int, error: str = "") -> None:
        self.finished_at = time.time()
        self.exit_code = exit_code
        self.error = error
        self.status = "failed" if error else "finished"

    def cancel(self) -> bool:
        """Request cancellation; returns ``True`` if the state changed.

        A queued job flips to ``cancelled`` immediately.  A running job is
        only flagged: :meth:`append_output` raises :class:`_Cancelled` at the
        next output boundary so the CLI stops cooperatively.
        """
        self._cancel_requested = True
        if self.status == "queued":
            self.status = "cancelled"
            self.finished_at = time.time()
            return True
        return False

    # -- serialisation --------------------------------------------------------

    def snapshot(self) -> dict[str, Any]:
        """JSON-serialisable job state (shared by list/detail endpoints)."""
        with self._lock:
            return {
                "id": self.id,
                "command": self.command,
                "argv": self.argv,
                "status": self.status,
                "exit_code": self.exit_code,
                "error": self.error,
                "created_at": self.created_at,
                "started_at": self.started_at,
                "finished_at": self.finished_at,
                "cancel_requested": self._cancel_requested,
                "output": list(self.output),
            }


class JobManager:
    """Submit, track and cancel background CLI jobs."""

    def __init__(self, workers: int = WORKERS, runner: Any = None) -> None:
        """:param runner: optional callable ``(job) -> int`` for tests."""
        self._pool = ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="sx-job"
        )
        self._jobs: OrderedDict[str, Job] = OrderedDict()
        self._lock = threading.Lock()
        self._runner = runner
        #: Lifetime counters (history is capped, these are not).
        self._started_total = 0
        self._finished_total = 0
        self._failed_total = 0
        self._cancelled_total = 0

    # -- API ---------------------------------------------------------------

    def start(self, command: str, argv: list[str]) -> Job:
        """Submit *command* (already argv-built) for background execution."""
        job = Job(command, argv)
        with self._lock:
            self._jobs[job.id] = job
            self._started_total += 1
            self._evict_finished_locked()
        job._future = self._pool.submit(self._execute, job)
        return job

    def get(self, job_id: str) -> Job | None:
        """Return the job with *job_id* (or ``None``)."""
        return self._jobs.get(job_id)

    def list(self) -> list[Job]:
        """Return every job, newest first."""
        return list(reversed(self._jobs.values()))

    def _evict_finished_locked(self) -> None:
        """Trim history down to :data:`MAX_HISTORY`, oldest finished first.

        Queued and running jobs are never evicted: dropping a live job would
        make its status endpoint 404 mid-run.
        """
        while len(self._jobs) > MAX_HISTORY:
            victim = next(
                (
                    job_id
                    for job_id, job in self._jobs.items()
                    if job.status in FINISHED_STATES
                ),
                None,
            )
            if victim is None:
                break
            self._jobs.pop(victim, None)

    def stats(self) -> dict[str, int]:
        """Job counts for the health/metrics endpoints (never raises)."""
        with self._lock:
            jobs = list(self._jobs.values())
            return {
                "history": len(jobs),
                "queued": sum(1 for j in jobs if j.status == "queued"),
                "running": sum(1 for j in jobs if j.status == "running"),
                "finished": sum(1 for j in jobs if j.status == "finished"),
                "failed": sum(1 for j in jobs if j.status == "failed"),
                "cancelled": sum(1 for j in jobs if j.status == "cancelled"),
                "started_total": self._started_total,
                "finished_total": self._finished_total,
                "failed_total": self._failed_total,
                "cancelled_total": self._cancelled_total,
            }


    def cancel(self, job_id: str) -> bool:
        """Cancel a queued job (or flag a running one for cooperative abort)."""
        job = self._jobs.get(job_id)
        if job is None:
            return False
        changed = job.cancel()
        future = job._future
        if future is not None:
            # Removes a not-yet-started job from the pool queue; a job that
            # already started returns False and stops via ``_execute``/writer.
            future.cancel()
        return changed

    def shutdown(self) -> None:
        """Stop the worker pool (used on app teardown and tests)."""
        self._pool.shutdown(wait=False, cancel_futures=True)

    def reset(self) -> None:
        """Forget every job (used by tests)."""
        with self._lock:
            self._jobs.clear()

    # -- execution ----------------------------------------------------------

    def _execute(self, job: Job) -> None:
        """Worker entrypoint (never raises)."""
        if job._cancel_requested:
            # The job was cancelled while queued (the future was already
            # claimed by the pool, so ``future.cancel()`` could not stop it).
            with job._lock:
                job.status = "cancelled"
                if job.finished_at is None:
                    job.finished_at = time.time()
                job.exit_code = None
            with self._lock:
                self._cancelled_total += 1
                self._evict_finished_locked()
            return

        runner = self._runner or run_cli_job
        job.mark_started()
        try:
            exit_code = runner(job) or 0
            job.mark_finished(exit_code)
            with self._lock:
                self._finished_total += 1
                self._evict_finished_locked()
        except _Cancelled:
            job.status = "cancelled"
            job.finished_at = time.time()
            job.exit_code = None
            with self._lock:
                self._cancelled_total += 1
                self._evict_finished_locked()
        except Exception as exc:  # noqa: BLE001 - a job failure is data, not a crash
            job.mark_finished(1, error=f"{type(exc).__name__}: {exc}")
            with self._lock:
                self._failed_total += 1
                self._evict_finished_locked()


def run_cli_job(job: Job) -> int:
    """Execute a job's argv through the real CLI with live output capture."""
    from ..cli.main import main

    with _capturing(job):
        try:
            # Authorisation happened when the job was submitted; the CLI must
            # not additionally consult the developer's local login session.
            result = main(job.argv, enforce_roles=False)
        except SystemExit as exc:  # argparse errors exit the process
            return exc.code if isinstance(exc.code, int) else 2
        return int(result) if result is not None else 0


class _capturing:
    """Context manager that routes the CLI output into a job's buffer.

    The console writes into a per-context sink (a ``ContextVar``), so two
    concurrent jobs never share ``sys.stdout`` and cannot mix their output.
    """

    def __init__(self, job: Job) -> None:
        self.job = job
        self._token: Any = None

    def __enter__(self) -> _capturing:
        from ..cli._console import set_output_sink

        self._token = set_output_sink(_JobWriter(self.job))
        return self

    def __exit__(self, *exc_info: Any) -> None:
        from ..cli._console import reset_output_sink

        if self._token is not None:
            reset_output_sink(self._token)
            self._token = None


class _JobWriter:
    """File-like sink that streams output into a :class:`Job`."""

    def __init__(self, job: Job) -> None:
        self.job = job

    def write(self, text: str) -> int:
        self.job.append_output(text)
        return len(text)

    def flush(self) -> None:
        pass

    def isatty(self) -> bool:
        # non-tty => rich renders plain text (no ANSI escapes)
        return False


#: Module-level manager shared by the Flask app (rebuilt by tests).
_manager: JobManager | None = None


def get_job_manager(force_new: bool = False) -> JobManager:
    """Return the shared :class:`JobManager` (and create it once)."""
    global _manager
    if _manager is None or force_new:
        if _manager is not None:
            _manager.shutdown()
        _manager = JobManager()
    return _manager


def reset_manager() -> None:
    """Forget the singleton's history (used by tests)."""
    if _manager is not None:
        _manager.reset()


__all__ = [
    "FINISHED_STATES",
    "Job",
    "JobManager",
    "MAX_HISTORY",
    "MAX_OUTPUT_LINES",
    "WORKERS",
    "get_job_manager",
    "reset_manager",
    "run_cli_job",
]
