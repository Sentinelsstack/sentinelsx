"""Flask application powering the SentinelsX web GUI.

Every tool action is executed by invoking the in-process CLI (``cli.main``)
with captured stdout, so the GUI always stays in sync with the command line.
Commands that support ``--json`` return structured data; everything else is
shown as preformatted text.
"""

from __future__ import annotations

import json
import shlex
import threading
import time
from typing import Any

from flask import (
    Flask,
    Response,
    g,
    jsonify,
    render_template,
    request,
    stream_with_context,
)

from ..core.utils import resource_path
from ..modules.exploit import get_exploit_manager
from ._api import API_VERSION, api_error
from ._runner import ALLOWED_COMMANDS, run_cli_args
from .jobs import FINISHED_STATES, get_job_manager

#: Creation time of the process (for the uptime metric).
_STARTED_AT = time.time()

#: Cache for the (relatively expensive) findings aggregation: ``{"at", "stamp",
#: "data"}``.  The stamp is the database file's mtime/size, so a write
#: invalidates the cache immediately instead of serving stale metrics.
_FINDINGS_CACHE: dict[str, Any] = {
    "at": 0.0,
    "stamp": None,
    "data": None,
    "lock": threading.Lock(),
}
_FINDINGS_TTL = 10.0

#: Process-wide workflow scheduler (started by ``sentinelsx web``).
_SCHEDULER: Any = None
_SCHEDULER_LOCK = threading.Lock()


def start_scheduler() -> Any:
    """Start the process-wide workflow scheduler (idempotent)."""
    global _SCHEDULER
    from ..modules.automation import Scheduler

    with _SCHEDULER_LOCK:
        if _SCHEDULER is None:
            _SCHEDULER = Scheduler()
            _SCHEDULER.start()
        return _SCHEDULER


def shutdown_scheduler() -> None:
    """Stop the process-wide workflow scheduler (best effort)."""
    global _SCHEDULER
    with _SCHEDULER_LOCK:
        if _SCHEDULER is not None:
            _SCHEDULER.shutdown()
            _SCHEDULER = None


def get_scheduler() -> Any:
    """Return the running scheduler, or ``None`` when it was not started."""
    return _SCHEDULER


def _db_stamp() -> tuple[str, int, int] | None:
    """Fingerprint of the findings database in use (``None`` when unavailable).

    The path is part of the key: the cache must never be shared between two
    different databases, and the stamp has to follow the database the engine
    is actually bound to.  Watching the default location instead would let an
    unrelated file decide when the aggregation is refreshed - and would keep a
    stale summary alive whenever the real database is elsewhere.
    """
    from ..core import database

    path = database.current_database_file()
    if path is None:
        return None
    try:
        stat = path.stat()
    except OSError:
        return None
    return (str(path), stat.st_mtime_ns, stat.st_size)


#: ``API_VERSION`` (the ``/api/v1`` prefix) and ``api_error`` come from
#: :mod:`sentinelsx.web._api`, so every JSON response shares one envelope.

#: How long an event-stream follows a job before giving up (the client can
#: reconnect; the job itself keeps running).
_STREAM_TIMEOUT = 300.0

#: Seconds between event-stream polls of the job state.
_STREAM_INTERVAL = 0.25


def _database_health() -> tuple[bool, str]:
    """Return ``(healthy, status)`` for the findings database."""
    try:
        from sqlalchemy import text

        from ..core import database

        if database.SessionLocal is None:
            database.init_db()
        session = database.get_session()
        try:
            session.execute(text("SELECT 1"))
        finally:
            session.close()
        return True, "ok"
    except Exception as exc:  # noqa: BLE001 - a probe must never raise
        return False, type(exc).__name__


def _findings_summary(ttl: float = _FINDINGS_TTL) -> dict[str, Any]:
    """Aggregate finding counts by severity and workflow status (cached).

    The cache is invalidated when the database in use changes, so a scan that
    finishes between two scrapes is reflected on the next one.  The database
    is resolved *before* the fingerprint is taken, so the key always describes
    the database the counts are read from.
    """
    try:
        from ..core import database

        if database.SessionLocal is None:
            database.init_db()
    except Exception:  # noqa: BLE001 - metrics must still render
        pass

    now = time.time()
    stamp = _db_stamp()
    with _FINDINGS_CACHE["lock"]:
        cached = _FINDINGS_CACHE["data"]
        if (
            cached is not None
            and stamp is not None
            and stamp == _FINDINGS_CACHE["stamp"]
            and now - float(_FINDINGS_CACHE["at"]) < ttl
        ):
            return cached
    data: dict[str, Any] = {"total": 0, "by_severity": {}, "by_status": {}}
    try:
        from sqlalchemy import func, select

        from ..core import database

        if database.SessionLocal is None:
            database.init_db()
        session = database.get_session()
        try:
            record = database.FindingRecord
            for value, count in session.execute(
                select(record.severity, func.count()).group_by(record.severity)
            ).all():
                data["by_severity"][str(value or "info")] = int(count)
            for value, count in session.execute(
                select(record.status, func.count()).group_by(record.status)
            ).all():
                data["by_status"][str(value or "new")] = int(count)
            data["total"] = int(
                session.execute(select(func.count()).select_from(record)).scalar() or 0
            )
        finally:
            session.close()
    except Exception:  # noqa: BLE001 - metrics must still render
        pass
    with _FINDINGS_CACHE["lock"]:
        _FINDINGS_CACHE["at"] = now
        _FINDINGS_CACHE["stamp"] = stamp
        _FINDINGS_CACHE["data"] = data
    return data


#: Curated form fields per command. Each entry: flag, label, kind, extra opts.
FORMS: dict[str, list[dict[str, Any]]] = {
    "recon": [
        {
            "flag": "--target",
            "label": "Target",
            "kind": "text",
            "required": True,
            "placeholder": "example.com",
        },
        {"flag": "--passive", "label": "Passive subdomains", "kind": "bool"},
        {"flag": "--active", "label": "Active subdomain brute force", "kind": "bool"},
        {"flag": "--dns", "label": "DNS records", "kind": "bool"},
        {"flag": "--whois", "label": "WHOIS", "kind": "bool"},
        {"flag": "--zone-transfer", "label": "Zone transfer attempt", "kind": "bool"},
    ],
    "scan": [
        {
            "flag": "--target",
            "label": "Target",
            "kind": "text",
            "required": True,
            "placeholder": "127.0.0.1",
        },
        {"flag": "--ports", "label": "Ports", "kind": "text", "default": "1-1000"},
        {
            "flag": "--scan-type",
            "label": "Technique",
            "kind": "select",
            "options": ["connect", "syn", "ack", "udp"],
            "default": "connect",
        },
        {"flag": "--version-detect", "label": "Version detection", "kind": "bool"},
        {
            "flag": "--scripts",
            "label": "Service probes / NSE scripts",
            "kind": "text",
            "placeholder": "default, or http,ssh,redis",
        },
        {"flag": "--os-fingerprint", "label": "OS fingerprint", "kind": "bool"},
        {
            "flag": "--timing",
            "label": "Timing template (0-5)",
            "kind": "select",
            "options": ["", "0", "1", "2", "3", "4", "5"],
        },
        {"flag": "--discover", "label": "Host discovery sweep (CIDR)", "kind": "bool"},
        {"flag": "--use-nmap", "label": "Use nmap binary (advanced)", "kind": "bool"},
        {"flag": "--aggressive", "label": "Aggressive (-A)", "kind": "bool"},
        {"flag": "--traceroute", "label": "Traceroute (nmap)", "kind": "bool"},
        {"flag": "--no-persist", "label": "Do not save to database", "kind": "bool"},
    ],
    "webapp": [
        {
            "flag": "--target",
            "label": "Target URL",
            "kind": "text",
            "required": True,
            "placeholder": "http://127.0.0.1:8080",
        },
        {"flag": "--crawl", "label": "Crawl pages and forms", "kind": "bool"},
        {"flag": "--dirs", "label": "Enumerate directories", "kind": "bool"},
        {"flag": "--waf", "label": "Fingerprint WAF", "kind": "bool"},
        {
            "flag": "--max-pages",
            "label": "Max crawl pages",
            "kind": "number",
            "default": "30",
        },
        {"flag": "--delay", "label": "Delay between requests (s)", "kind": "number"},
        {"flag": "--wordlist", "label": "Wordlist (dirs)", "kind": "text"},
        {
            "flag": "--allow-subdomains",
            "label": "Also crawl subdomains",
            "kind": "bool",
        },
    ],
    "exploit": [
        {"flag": "--list", "label": "List built-in exploits only", "kind": "bool"},
        {"flag": "--search", "label": "Search exploits", "kind": "text"},
        {
            "flag": "--target",
            "label": "Target",
            "kind": "text",
            "placeholder": "10.0.0.5",
        },
        {
            "flag": "--exploit",
            "label": "Exploit name",
            "kind": "text",
            "placeholder": "http_command_injection",
        },
        {"flag": "--reverse-shell", "label": "Spawn reverse shell", "kind": "bool"},
        {"flag": "--lhost", "label": "LHOST (callback)", "kind": "text"},
        {"flag": "--lport", "label": "LPORT", "kind": "number"},
    ],
    "payload": [
        {
            "flag": "__payload",
            "label": "Payload",
            "kind": "select",
            "options": [
                "windows/powershell_reverse_tcp",
                "linux/python_reverse_tcp",
                "linux/python_bind_tcp",
                "linux/bash_reverse_tcp",
                "linux/x64/shell_reverse_tcp",
            ],
            "positional": True,
            "required": True,
        },
        {"flag": "--lhost", "label": "LHOST (callback)", "kind": "text"},
        {"flag": "--lport", "label": "LPORT", "kind": "number"},
        {
            "flag": "--format",
            "label": "Format (msfvenom backends: exe/dll/elf/apk)",
            "kind": "text",
            "placeholder": "ps1, py, sh, bin",
        },
        {
            "flag": "--encoder",
            "label": "Encoder",
            "kind": "select",
            "options": [
                "",
                "sentinelsx/base64",
                "sentinelsx/xor",
                "sentinelsx/chr",
            ],
        },
        {"flag": "--iterations", "label": "Encoder layers", "kind": "number"},
        {"flag": "--output", "label": "Output file", "kind": "text"},
    ],
    "handler": [
        {"flag": "--lhost", "label": "Listen address", "kind": "text"},
        {"flag": "--lport", "label": "Listen port", "kind": "number"},
        {
            "flag": "--duration",
            "label": "Auto-stop after (seconds)",
            "kind": "number",
            "placeholder": "run until you cancel or Ctrl+C",
        },
    ],
    "password": [
        {
            "flag": "__action",
            "label": "Action",
            "kind": "select",
            "options": ["lists", "generate", "crack", "brute"],
            "default": "lists",
            "positional": True,
        },
        {
            "flag": "--word",
            "label": "Words (generate)",
            "kind": "text",
            "split": True,
            "placeholder": "summer river 2026",
        },
    ],
    "transform": [
        {
            "flag": "__input",
            "label": "Input text",
            "kind": "textarea",
            "placeholder": "SGVsbG8=",
            "positional": True,
        },
        {
            "flag": "--recipe",
            "label": "Recipe (comma-separated ops)",
            "kind": "text",
            "placeholder": "from_base64,to_hex",
        },
        {"flag": "--list", "label": "List available operations", "kind": "bool"},
    ],
    "defensive": [
        {
            "flag": "--action",
            "label": "Action",
            "kind": "select",
            "options": ["assess", "harden", "analyze-log", "detect"],
            "default": "detect",
            "required": True,
        },
        {"flag": "--data", "label": "Data to scan (detect)", "kind": "textarea"},
        {"flag": "--scan-result", "label": "Scan result JSON path", "kind": "text"},
        {"flag": "--log-file", "label": "Log file path", "kind": "text"},
    ],
}


def _parse_run_id(raw: str | None) -> tuple[int | None, str | None]:
    """Parse the optional ``run_id`` query filter.

    Returns ``(value, error)``; an empty/missing filter is ``(None, None)``.
    """
    if raw is None or raw == "":
        return None, None
    try:
        return int(raw), None
    except ValueError:
        return None, f"run_id must be an integer, got {raw!r}"


def _dispatch_allowed(command: str) -> str | None:
    """Role policy for tool dispatch (``None`` = allowed, else the error)."""
    from ..core.auth import can_run_command

    role = getattr(g, "sx_role", None)
    if role is None or can_run_command(role, command):
        return None
    allowed = sorted(
        name
        for name in ALLOWED_COMMANDS
        if can_run_command(role, name)
    )
    return (
        f"role '{role}' may not invoke '{command}'; "
        f"allowed commands: {', '.join(allowed) or 'none'}"
    )


def create_app(auth: Any = None) -> Flask:
    """Create the SentinelsX web GUI application.

    Args:
        auth: Optional :class:`sentinelsx.web.auth.AuthConfig`; when given the
            app is instrumented with the JWT/RBAC/CSRF guard
            (:mod:`sentinelsx.web.auth`) and tool dispatch honours the
            authenticated role. ``None`` keeps the historical unauthenticated
            local-console behaviour.
    """
    base = resource_path("web")
    app = Flask(
        "sentinelsx_web",
        template_folder=str(base / "templates"),
        static_folder=str(base / "static"),
    )
    app.config["JSON_SORT_KEYS"] = False

    if auth is not None:
        from .auth import attach

        attach(app, auth)

    def _role() -> str | None:
        """Authenticated role name for this request (None = auth disabled)."""
        return getattr(g, "sx_role", None) if auth is not None else None

    def _actor() -> str:
        """Audit actor for this request (the signed-in user, else ``web``)."""
        return getattr(g, "sx_username", None) or "web"

    def _can_audit() -> bool:
        """Audit history is operator/admin only (open when auth is disabled)."""
        return _role() in (None, "admin", "operator")

    def _audit_view(action: str, user: str, limit: int) -> dict[str, Any]:
        """Recent audit events + chain status, newest first (best effort)."""
        from ..core.audit import get_audit_logger, verify_log

        try:
            raw_entries = get_audit_logger().read_entries()
        except Exception:  # noqa: BLE001 - unreadable log is reported by verify
            raw_entries = []
        normalised = [
            {
                "timestamp": str(entry.get("timestamp", "")),
                "user": str(entry.get("user", "")),
                "action": str(entry.get("action", "")),
                "details": str(entry.get("details", "")),
                "ip": str(entry.get("ip", "")),
            }
            for entry in reversed(raw_entries)
        ]
        filtered = [
            entry
            for entry in normalised
            if (not action or entry["action"] == action)
            and (not user or entry["user"] == user)
        ]
        try:
            ok, message, verified = verify_log()
        except Exception as exc:  # noqa: BLE001 - missing key/log must not break the page
            ok, message, verified = False, f"could not verify: {exc}", 0
        return {
            "entries": filtered[:limit],
            "total": len(filtered),
            "actions": sorted({entry["action"] for entry in normalised if entry["action"]}),
            "users": sorted({entry["user"] for entry in normalised if entry["user"]}),
            "verify_ok": bool(ok),
            "verify_message": message,
            "verify_entries": int(verified),
        }

    def _parse_triage_body(
        body: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, tuple[Any, int] | None]:
        """Validate a triage payload; returns ``(kwargs, error_response)``."""
        from ..core.findings import STATUSES

        status = body.get("status")
        add_tags = body.get("add_tags") or []
        remove_tags = body.get("remove_tags") or []
        assignee = body.get("assignee")
        clear_assignee = bool(body.get("clear_assignee", False))
        note = str(body.get("note") or "").strip()
        if status is not None and status not in STATUSES:
            return None, api_error(
                f"unknown status '{status}' (expected one of: "
                f"{', '.join(STATUSES)})",
                400,
            )
        for name, value in (("add_tags", add_tags), ("remove_tags", remove_tags)):
            if not isinstance(value, list) or not all(
                isinstance(item, str) for item in value
            ):
                return None, api_error(f"{name} must be a list of strings", 400)
        if assignee is not None and not isinstance(assignee, str):
            return None, api_error("assignee must be a string", 400)
        if not isinstance(body.get("note", ""), str):
            return None, api_error("note must be a string", 400)
        if (
            status is None
            and not add_tags
            and not remove_tags
            and assignee is None
            and not clear_assignee
            and not note
        ):
            return None, api_error("nothing to change", 400)
        return (
            {
                "status": status,
                "add_tags": add_tags,
                "remove_tags": remove_tags,
                "assignee": assignee,
                "clear_assignee": clear_assignee,
                "note": note,
            },
            None,
        )

    def _triage_history(finding_id: str, limit: int = 50) -> list[dict[str, Any]]:
        """Triage audit events for one finding, newest first."""
        from ..core.audit import get_audit_logger

        prefix = f"{finding_id}:"
        try:
            entries = get_audit_logger().read_entries()
        except Exception:  # noqa: BLE001 - history is best effort
            return []
        events = [
            {
                "timestamp": str(entry.get("timestamp", "")),
                "user": str(entry.get("user", "")),
                "details": str(entry.get("details", ""))[len(prefix) :].strip(),
                "ip": str(entry.get("ip", "")),
            }
            for entry in entries
            if entry.get("action") == "findings.triage"
            and str(entry.get("details", "")).startswith(prefix)
        ]
        return list(reversed(events))[: max(1, limit)]

    # -- operations --------------------------------------------------------

    @app.get("/healthz")
    def healthz() -> Any:
        """Liveness/readiness probe (no secrets, aggregate state only)."""
        from .. import __version__

        ok, database_status = _database_health()
        payload = {
            "status": "ok" if ok else "degraded",
            "version": __version__,
            "uptime_seconds": int(time.time() - _STARTED_AT),
            "database": database_status,
            "auth": auth is not None,
            "jobs": get_job_manager().stats(),
        }
        return jsonify(payload), (200 if ok else 503)

    @app.get("/metrics")
    def metrics() -> Any:
        """Prometheus text exposition (aggregate counters only)."""
        from .. import __version__

        stats = get_job_manager().stats()
        summary = _findings_summary()
        lines = [
            "# HELP sentinelsx_up Uptime in seconds.",
            "# TYPE sentinelsx_up gauge",
            "sentinelsx_up 1",
            "# HELP sentinelsx_info Build information.",
            "# TYPE sentinelsx_info gauge",
            f'sentinelsx_info{{version="{__version__}",api="{API_VERSION}"}} 1',
            "# HELP sentinelsx_uptime_seconds Uptime in seconds.",
            "# TYPE sentinelsx_uptime_seconds gauge",
            f"sentinelsx_uptime_seconds {int(time.time() - _STARTED_AT)}",
            "# HELP sentinelsx_jobs_started_total Jobs submitted since start.",
            "# TYPE sentinelsx_jobs_started_total counter",
            f"sentinelsx_jobs_started_total {stats['started_total']}",
            "# HELP sentinelsx_jobs_finished_total Jobs that finished since start.",
            "# TYPE sentinelsx_jobs_finished_total counter",
            f"sentinelsx_jobs_finished_total {stats['finished_total']}",
            "# HELP sentinelsx_jobs_failed_total Jobs that failed since start.",
            "# TYPE sentinelsx_jobs_failed_total counter",
            f"sentinelsx_jobs_failed_total {stats['failed_total']}",
            "# HELP sentinelsx_jobs_cancelled_total Jobs cancelled since start.",
            "# TYPE sentinelsx_jobs_cancelled_total counter",
            f"sentinelsx_jobs_cancelled_total {stats['cancelled_total']}",
            "# HELP sentinelsx_jobs_running Jobs currently running.",
            "# TYPE sentinelsx_jobs_running gauge",
            f"sentinelsx_jobs_running {stats['running']}",
            "# HELP sentinelsx_findings_total Persisted findings.",
            "# TYPE sentinelsx_findings_total gauge",
            f"sentinelsx_findings_total {summary['total']}",
            "# HELP sentinelsx_findings Findings by severity.",
            "# TYPE sentinelsx_findings gauge",
        ]
        for severity, count in sorted(summary["by_severity"].items()):
            lines.append(f'sentinelsx_findings{{severity="{severity}"}} {count}')
        lines += [
            "# HELP sentinelsx_findings_by_status Findings by workflow status.",
            "# TYPE sentinelsx_findings_by_status gauge",
        ]
        for status, count in sorted(summary["by_status"].items()):
            lines.append(f'sentinelsx_findings_by_status{{status="{status}"}} {count}')
        return Response("\n".join(lines) + "\n", mimetype="text/plain; version=0.0.4")

    # -- JSON API v1 -------------------------------------------------------

    @app.get("/api/v1/version")
    def api_v1_version() -> Any:
        """API discovery: version and the stable endpoint list."""
        from .. import __version__

        return jsonify(
            {
                "api": API_VERSION,
                "version": __version__,
                "endpoints": [
                    "/api/v1/version",
                    "/api/v1/findings",
                    "/api/v1/findings/export",
                    "/api/v1/findings/summary",
                    "/api/v1/findings/<id>",
                    "/api/v1/findings/<id>/history",
                    "/api/v1/findings/<id>/triage",
                    "/api/v1/findings/triage",
                    "/api/v1/runs",
                    "/api/v1/runs/storage",
                    "/api/v1/runs/prune",
                    "/api/v1/runs/<id>",
                    "/api/v1/jobs",
                    "/api/v1/jobs/<id>",
                    "/api/v1/jobs/<id>/stream",
                    "/api/v1/audit",
                ],
                "health": "/healthz",
                "metrics": "/metrics",
            }
        )

    @app.get("/api/v1/findings")
    def api_v1_findings() -> Any:
        """Query persisted findings (CLI filters plus offset/limit paging)."""
        from ..core.findings import count_findings, load_findings

        args = request.args
        try:
            limit = int(args.get("limit", "100"))
            offset = int(args.get("offset", "0"))
        except ValueError:
            return api_error("limit and offset must be integers", 400)
        limit = max(0, min(limit, 1000))
        offset = max(0, offset)
        run_id, run_error = _parse_run_id(args.get("run_id"))
        if run_error:
            return jsonify({"api": API_VERSION, "error": run_error}), 400
        filters: dict[str, Any] = {
            "module": args.get("module") or None,
            "severity": args.get("severity") or None,
            "target": args.get("target") or None,
            "category": args.get("category") or None,
            "status": args.get("status") or None,
            "confidence": args.get("confidence") or None,
            "tag": args.get("tag") or None,
            "assignee": args.get("assignee") or None,
            "run_id": run_id,
        }
        try:
            findings = load_findings(**filters, limit=limit, offset=offset)
            total = count_findings(**filters)
        except Exception as exc:  # noqa: BLE001 - surface DB errors as 500
            return jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}), 500
        response = jsonify(
            {
                "api": API_VERSION,
                "count": len(findings),
                "total": total,
                "offset": offset,
                "limit": limit,
                "findings": [f.to_dict() for f in findings],
            }
        )
        response.headers["X-Total-Count"] = str(total)
        return response

    @app.get("/api/v1/findings/summary")
    def api_v1_findings_summary() -> Any:
        """Aggregate finding counts (severity/status/module/confidence)."""
        from ..core.findings import summarize_findings

        run_id, run_error = _parse_run_id(request.args.get("run_id"))
        if run_error:
            return jsonify({"api": API_VERSION, "error": run_error}), 400
        try:
            summary = summarize_findings(
                module=request.args.get("module") or None,
                severity=request.args.get("severity") or None,
                target=request.args.get("target") or None,
                category=request.args.get("category") or None,
                status=request.args.get("status") or None,
                confidence=request.args.get("confidence") or None,
                tag=request.args.get("tag") or None,
                assignee=request.args.get("assignee") or None,
                run_id=run_id,
            )
        except Exception as exc:  # noqa: BLE001 - surface DB errors as 500
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        return jsonify({"api": API_VERSION, "summary": summary})

    @app.get("/api/v1/findings/export")
    def api_v1_findings_export() -> Any:
        """Download the selected findings as CSV, JSONL or SARIF."""
        from datetime import datetime, timezone

        from ..core.findings import (
            load_findings,
            render_findings,
            split_triaged,
        )

        args = request.args
        fmt = (args.get("format") or "csv").lower()
        if fmt not in ("csv", "jsonl", "sarif"):
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": (
                            f"unknown format '{fmt}' (expected csv, jsonl or sarif)"
                        ),
                    }
                ),
                400,
            )
        try:
            limit = int(args.get("limit", "0"))
        except ValueError:
            return api_error("limit must be an integer", 400)
        limit = max(0, min(limit, 100_000))
        include_triaged = (args.get("include_triaged") or "1").lower() not in (
            "0",
            "false",
            "no",
        )
        run_id, run_error = _parse_run_id(args.get("run_id"))
        if run_error:
            return jsonify({"api": API_VERSION, "error": run_error}), 400
        try:
            findings = load_findings(
                module=args.get("module") or None,
                severity=args.get("severity") or None,
                target=args.get("target") or None,
                category=args.get("category") or None,
                status=args.get("status") or None,
                confidence=args.get("confidence") or None,
                tag=args.get("tag") or None,
                assignee=args.get("assignee") or None,
                run_id=run_id,
                limit=limit or None,
            )
            if not include_triaged:
                findings, _dismissed = split_triaged(findings)
        except Exception as exc:  # noqa: BLE001 - surface DB errors as 500
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        if fmt == "sarif":
            from ..core.sarif import build_sarif

            body = json.dumps(build_sarif(findings), indent=2)
            extension, mimetype = "sarif", "application/sarif+json"
        else:
            body = render_findings(findings, fmt)
            extension = fmt
            mimetype = "text/csv" if fmt == "csv" else "application/x-ndjson"
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        filename = f"sentinelsx-findings-{timestamp}.{extension}"
        return Response(
            body,
            mimetype=mimetype,
            headers={"Content-Disposition": f'attachment; filename="{filename}"'},
        )

    @app.get("/api/v1/runs")
    def api_v1_runs() -> Any:
        """List the generic run ledger (newest first, filterable)."""
        from ..core.runs import RUN_STATUSES, count_runs, list_runs

        args = request.args
        try:
            limit = int(args.get("limit", "50"))
            offset = int(args.get("offset", "0"))
        except ValueError:
            return (
                jsonify({"api": API_VERSION, "error": "limit and offset must be integers"}),
                400,
            )
        limit = max(0, min(limit, 500))
        offset = max(0, offset)
        status = args.get("status") or None
        if status and status not in RUN_STATUSES:
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": (
                            f"unknown run status {status!r} "
                            f"(expected one of {', '.join(RUN_STATUSES)})"
                        ),
                    }
                ),
                400,
            )
        filters: dict[str, Any] = {
            "module": args.get("module") or None,
            "target": args.get("target") or None,
            "status": status,
        }
        try:
            runs = list_runs(**filters, limit=limit, offset=offset)
            total = count_runs(**filters)
        except Exception as exc:  # noqa: BLE001 - surface DB errors as 500
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        response = jsonify(
            {
                "api": API_VERSION,
                "count": len(runs),
                "total": total,
                "offset": offset,
                "limit": limit,
                "runs": runs,
            }
        )
        response.headers["X-Total-Count"] = str(total)
        return response

    @app.get("/api/v1/runs/storage")
    def api_v1_runs_storage() -> Any:
        """Report database, run-ledger and raw-archive storage usage."""
        from ..core.runs import storage_stats

        try:
            stats = storage_stats()
        except Exception as exc:  # noqa: BLE001 - surface DB errors as 500
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        return jsonify({"api": API_VERSION, "storage": stats})

    @app.post("/api/v1/runs/prune")
    def api_v1_runs_prune() -> Any:
        """Delete old runs or clear their raw archive (admin, dry-run default).

        JSON body: ``older_than_days`` (required), ``raw_only``, ``module``,
        ``target``, ``vacuum``, ``dry_run`` (default true) and ``confirm``
        (required when ``dry_run`` is false).  Findings are never deleted;
        deleting a run only clears its historical ``run_id`` link.
        """
        from datetime import datetime, timedelta, timezone

        from ..core import database
        from ..core.audit import log_event
        from ..core.runs import prune_runs

        if _role() not in (None, "admin"):
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "run retention requires admin privileges",
                    }
                ),
                403,
            )
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return (
                jsonify(
                    {"api": API_VERSION, "error": "a JSON object body is required"}
                ),
                400,
            )
        raw_days = body.get("older_than_days")
        if isinstance(raw_days, bool):
            return (
                jsonify({"api": API_VERSION, "error": "older_than_days must be an integer"}),
                400,
            )
        try:
            days = int(raw_days)  # type: ignore[arg-type]
        except (TypeError, ValueError):
            return (
                jsonify({"api": API_VERSION, "error": "older_than_days must be an integer"}),
                400,
            )
        if days < 1:
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "older_than_days must be at least 1",
                    }
                ),
                400,
            )

        def _flag(name: str, default: bool) -> bool:
            value = body.get(name, default)
            if isinstance(value, str):
                return value.strip().lower() in ("1", "true", "yes", "on")
            return bool(value)

        module = body.get("module")
        target = body.get("target")
        if module is not None and not isinstance(module, str):
            return (
                jsonify({"api": API_VERSION, "error": "module must be a string"}),
                400,
            )
        if target is not None and not isinstance(target, str):
            return (
                jsonify({"api": API_VERSION, "error": "target must be a string"}),
                400,
            )
        if module is not None and not module.strip():
            return (
                jsonify({"api": API_VERSION, "error": "module must not be blank"}),
                400,
            )
        if target is not None and not target.strip():
            return (
                jsonify({"api": API_VERSION, "error": "target must not be blank"}),
                400,
            )
        raw_only = _flag("raw_only", False)
        vacuum = _flag("vacuum", False)
        dry_run = _flag("dry_run", True)
        confirm = _flag("confirm", False)
        if not dry_run and not confirm:
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": (
                            "confirm=true is required when dry_run is false"
                        ),
                    }
                ),
                400,
            )
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        try:
            report = prune_runs(
                cutoff,
                raw_only=raw_only,
                module=module or None,
                target=target or None,
                dry_run=dry_run,
            )
        except Exception as exc:  # noqa: BLE001 - surface DB errors as 500
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        payload: dict[str, Any] = {
            "api": API_VERSION,
            **report,
            "older_than_days": days,
            "cutoff": cutoff.isoformat(),
            "module": module or None,
            "target": target or None,
        }
        if vacuum:
            if dry_run:
                payload["vacuumed"] = False
                payload["vacuum_skipped"] = "dry run"
            else:
                try:
                    database.vacuum()
                    payload["vacuumed"] = True
                except Exception as exc:  # noqa: BLE001 - the prune succeeded
                    payload["vacuumed"] = False
                    payload["vacuum_error"] = str(exc)
        if report["changed"]:
            mode = "raw" if raw_only else "delete"
            details = (
                f"mode={mode} older_than={days}d matched={report['matched']} "
                f"changed={report['changed']} detached={report['detached_findings']} "
                f"vulns={report['deleted_vulnerabilities']}"
                + (f" module={module}" if module else "")
                + (f" target={target}*" if target else "")
            )
            try:
                log_event(user=_actor(), action="runs.prune", details=details)
                payload["audited"] = True
            except Exception as exc:  # noqa: BLE001 - never fail a completed prune
                payload["audited"] = False
                payload["audit_error"] = str(exc)
        return jsonify(payload)

    @app.get("/api/v1/runs/<int:run_id>")
    def api_v1_run(run_id: int) -> Any:
        """One run with its metadata and the findings it produced."""
        from ..core.findings import count_findings, load_findings
        from ..core.runs import get_run

        run = get_run(run_id)
        if run is None:
            return jsonify({"api": API_VERSION, "error": "no such run"}), 404
        args = request.args
        try:
            limit = int(args.get("limit", "200"))
            offset = int(args.get("offset", "0"))
        except ValueError:
            return (
                jsonify({"api": API_VERSION, "error": "limit and offset must be integers"}),
                400,
            )
        limit = max(0, min(limit, 1000))
        offset = max(0, offset)
        try:
            findings = load_findings(run_id=run_id, limit=limit, offset=offset)
            total = count_findings(run_id=run_id)
        except Exception as exc:  # noqa: BLE001 - surface DB errors as 500
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        return jsonify(
            {
                "api": API_VERSION,
                "run": run,
                "count": len(findings),
                "total": total,
                "offset": offset,
                "limit": limit,
                "findings": [finding.to_dict() for finding in findings],
            }
        )

    # -- workflow automation (Batch 12) ------------------------------------

    def _automation_allowed() -> bool:
        """Schedules and workflow execution require operator or admin."""
        return _role() in (None, "admin", "operator")

    @app.get("/api/v1/workflows")
    def api_v1_workflows() -> Any:
        """List workflow profiles and their validation status."""
        from ..modules.automation import list_profiles

        return jsonify({"api": API_VERSION, "workflows": list_profiles()})

    @app.post("/api/v1/workflows/run")
    def api_v1_workflow_run() -> Any:
        """Start a workflow profile as a background job."""
        if not _automation_allowed():
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "workflow execution requires operator privileges",
                    }
                ),
                403,
            )
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"api": API_VERSION, "error": "a JSON object body is required"}), 400
        profile = str(body.get("profile") or "full-assessment").strip()
        if not profile:
            return jsonify({"api": API_VERSION, "error": "profile must not be blank"}), 400
        target = body.get("target")
        if target is not None and not isinstance(target, str):
            return jsonify({"api": API_VERSION, "error": "target must be a string"}), 400
        target = (target or "").strip()
        scope = body.get("scope")
        if scope is not None and not isinstance(scope, str):
            return jsonify({"api": API_VERSION, "error": "scope must be a string"}), 400
        scope = (scope or "").strip()
        persist = bool(body.get("persist", False))
        from ..modules.automation import AutomationManager, validate_workflow

        try:
            workflow = AutomationManager().load_profile(profile)
        except Exception as exc:  # noqa: BLE001 - unknown profile is a user error
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": f"cannot load workflow profile {profile!r}: {exc}",
                    }
                ),
                400,
            )
        errors = validate_workflow(workflow)
        if errors:
            return (
                jsonify({"api": API_VERSION, "error": "; ".join(errors)}),
                400,
            )
        argv = ["workflow", "run", "--profile", profile, "--json"]
        if target:
            argv.extend(["--target", target])
        if scope:
            argv.extend(["--scope", scope])
        if persist:
            argv.append("--persist")
        job = get_job_manager().start("workflow", argv)
        return jsonify({"api": API_VERSION, "job": job.snapshot()}), 202

    @app.get("/api/v1/schedules")
    def api_v1_schedules() -> Any:
        """List persisted workflow schedules."""
        from ..core.workflows import list_schedules

        try:
            schedules = list_schedules()
        except Exception as exc:  # noqa: BLE001
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        return jsonify(
            {"api": API_VERSION, "count": len(schedules), "schedules": schedules}
        )

    @app.post("/api/v1/schedules")
    def api_v1_schedule_create() -> Any:
        """Create a persisted workflow schedule."""
        if not _automation_allowed():
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "schedule management requires operator privileges",
                    }
                ),
                403,
            )
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"api": API_VERSION, "error": "a JSON object body is required"}), 400
        profile = str(body.get("profile") or "full-assessment").strip()
        name = str(body.get("name") or "").strip() or profile
        target = body.get("target")
        if target is not None and not isinstance(target, str):
            return jsonify({"api": API_VERSION, "error": "target must be a string"}), 400
        scope = body.get("scope")
        if scope is not None and not isinstance(scope, str):
            return jsonify({"api": API_VERSION, "error": "scope must be a string"}), 400
        trigger_type = str(body.get("trigger_type") or "daily").strip().lower()
        try:
            hour = int(body.get("hour", 2))
            minute = int(body.get("minute", 0))
            interval_minutes = body.get("interval_minutes")
            interval_minutes = (
                None if interval_minutes is None else int(interval_minutes)
            )
        except (TypeError, ValueError):
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "hour, minute and interval_minutes must be integers",
                    }
                ),
                400,
            )
        from ..core.workflows import create_schedule
        from ..modules.automation import AutomationManager

        try:
            workflow = AutomationManager().load_profile(profile)
            row = create_schedule(
                name,
                workflow,
                trigger_type=trigger_type,
                hour=hour,
                minute=minute,
                interval_minutes=interval_minutes,
                target=target,
                scope=scope,
                persist=bool(body.get("persist", True)),
                enabled=bool(body.get("enabled", True)),
                actor=_actor(),
            )
        except ValueError as exc:
            return jsonify({"api": API_VERSION, "error": str(exc)}), 400
        except Exception as exc:  # noqa: BLE001 - missing profile/DB errors
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                400,
            )
        scheduler = get_scheduler()
        if scheduler is not None:
            scheduler.sync_schedule(row["id"])
        return jsonify({"api": API_VERSION, "schedule": row}), 201

    @app.patch("/api/v1/schedules/<int:schedule_id>")
    def api_v1_schedule_update(schedule_id: int) -> Any:
        """Enable or pause a schedule."""
        if not _automation_allowed():
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "schedule management requires operator privileges",
                    }
                ),
                403,
            )
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or not isinstance(body.get("enabled"), bool):
            return (
                jsonify(
                    {"api": API_VERSION, "error": "enabled must be a boolean"}
                ),
                400,
            )
        from ..core.workflows import set_schedule_enabled

        try:
            row = set_schedule_enabled(
                schedule_id, bool(body["enabled"]), actor=_actor()
            )
        except LookupError as exc:
            return jsonify({"api": API_VERSION, "error": str(exc)}), 404
        scheduler = get_scheduler()
        if scheduler is not None:
            scheduler.sync_schedule(schedule_id)
        return jsonify({"api": API_VERSION, "schedule": row})

    @app.delete("/api/v1/schedules/<int:schedule_id>")
    def api_v1_schedule_delete(schedule_id: int) -> Any:
        """Delete a persisted schedule."""
        if not _automation_allowed():
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "schedule management requires operator privileges",
                    }
                ),
                403,
            )
        from ..core.workflows import delete_schedule

        if not delete_schedule(schedule_id, actor=_actor()):
            return jsonify({"api": API_VERSION, "error": "no such schedule"}), 404
        scheduler = get_scheduler()
        if scheduler is not None:
            scheduler.remove_schedule(schedule_id)
        return jsonify({"api": API_VERSION, "id": schedule_id, "deleted": True})

    @app.post("/api/v1/schedules/<int:schedule_id>/run")
    def api_v1_schedule_run(schedule_id: int) -> Any:
        """Execute a schedule immediately as a background job."""
        if not _automation_allowed():
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "schedule execution requires operator privileges",
                    }
                ),
                403,
            )
        from ..core.workflows import get_schedule

        if get_schedule(schedule_id) is None:
            return jsonify({"api": API_VERSION, "error": "no such schedule"}), 404
        job = get_job_manager().start(
            "schedule", ["schedule", "run", "--id", str(schedule_id), "--json"]
        )
        return jsonify({"api": API_VERSION, "job": job.snapshot()}), 202

    # -- target inventory (Batch 13) ---------------------------------------

    def _targets_allowed() -> bool:
        """Inventory mutations require operator or admin."""
        return _role() in (None, "admin", "operator")

    @app.get("/api/v1/targets")
    def api_v1_targets() -> Any:
        """List the target inventory with findings/runs/schedules rollups."""
        from ..core.targets import count_targets, list_targets

        args = request.args
        try:
            limit = int(args.get("limit", "200"))
            offset = int(args.get("offset", "0"))
        except ValueError:
            return (
                jsonify({"api": API_VERSION, "error": "limit and offset must be integers"}),
                400,
            )
        limit = max(0, min(limit, 1000))
        offset = max(0, offset)
        filters = {
            "status": args.get("status") or None,
            "criticality": args.get("criticality") or None,
            "tag": args.get("tag") or None,
            "search": args.get("search") or None,
        }
        try:
            targets = list_targets(**filters, limit=limit, offset=offset)
            total = count_targets(**filters)
        except ValueError as exc:
            return jsonify({"api": API_VERSION, "error": str(exc)}), 400
        except Exception as exc:  # noqa: BLE001 - surface DB errors as 500
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        return jsonify(
            {
                "api": API_VERSION,
                "count": len(targets),
                "total": total,
                "offset": offset,
                "limit": limit,
                "targets": targets,
            }
        )

    @app.get("/api/v1/targets/summary")
    def api_v1_targets_summary() -> Any:
        """Coverage, open-finding totals and the riskiest inventory assets."""
        from ..core.coverage import inventory_summary

        try:
            summary = inventory_summary()
        except Exception as exc:  # noqa: BLE001 - surface DB errors as 500
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        return jsonify({"api": API_VERSION, "summary": summary})

    @app.get("/api/v1/targets/stale")
    def api_v1_targets_stale() -> Any:
        """Assets whose last run is older than ``days`` (or missing)."""
        from ..core.coverage import stale_targets

        args = request.args
        try:
            days = int(args.get("days", "30"))
        except ValueError:
            return (
                jsonify({"api": API_VERSION, "error": "days must be an integer"}),
                400,
            )
        include_retired = str(args.get("include_retired", "")).lower() in (
            "1",
            "true",
            "yes",
        )
        try:
            targets = stale_targets(days=days, include_retired=include_retired)
        except ValueError as exc:
            return jsonify({"api": API_VERSION, "error": str(exc)}), 400
        except Exception as exc:  # noqa: BLE001 - surface DB errors as 500
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        return jsonify(
            {
                "api": API_VERSION,
                "days": days,
                "count": len(targets),
                "targets": targets,
            }
        )

    @app.post("/api/v1/targets")
    def api_v1_target_create() -> Any:
        """Add one host to the inventory (operator/admin)."""
        if not _targets_allowed():
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "target management requires operator privileges",
                    }
                ),
                403,
            )
        body = request.get_json(silent=True)
        if not isinstance(body, dict):
            return jsonify({"api": API_VERSION, "error": "a JSON object body is required"}), 400
        host = body.get("host")
        if not isinstance(host, str) or not host.strip():
            return jsonify({"api": API_VERSION, "error": "host is required"}), 400
        for key in ("name", "ip", "description", "owner"):
            if body.get(key) is not None and not isinstance(body.get(key), str):
                return jsonify({"api": API_VERSION, "error": f"{key} must be a string"}), 400
        tags = body.get("tags")
        if tags is not None and not isinstance(tags, (str, list)):
            return (
                jsonify({"api": API_VERSION, "error": "tags must be a string or array"}),
                400,
            )
        from ..core.targets import add_target

        try:
            row = add_target(
                host,
                name=body.get("name"),
                ip=body.get("ip"),
                description=str(body.get("description") or ""),
                tags=tags,
                criticality=str(body.get("criticality") or "info"),
                status=str(body.get("status") or "active"),
                owner=body.get("owner"),
                actor=_actor(),
            )
        except ValueError as exc:
            return jsonify({"api": API_VERSION, "error": str(exc)}), 400
        except Exception as exc:  # noqa: BLE001
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        return jsonify({"api": API_VERSION, "target": row}), 201

    @app.get("/api/v1/targets/<int:target_id>")
    def api_v1_target(target_id: int) -> Any:
        """One inventory row with its rollups."""
        from ..core.targets import get_target

        row = get_target(target_id)
        if row is None:
            return jsonify({"api": API_VERSION, "error": "no such target"}), 404
        return jsonify({"api": API_VERSION, "target": row})

    @app.get("/api/v1/targets/<int:target_id>/profile")
    def api_v1_target_profile(target_id: int) -> Any:
        """One asset with its exact findings, runs and schedules."""
        from ..core.coverage import target_profile

        profile = target_profile(target_id)
        if profile is None:
            return jsonify({"api": API_VERSION, "error": "no such target"}), 404
        return jsonify(
            {
                "api": API_VERSION,
                "target": profile["target"],
                "risk_score": profile["risk_score"],
                "freshness": profile["freshness"],
                "days_since_run": profile["days_since_run"],
                "findings": profile["findings"],
                "runs": profile["runs"],
                "schedules": profile["schedules"],
            }
        )

    @app.get("/api/v1/targets/<int:target_id>/trend")
    def api_v1_target_trend(target_id: int) -> Any:
        """Chronological finding trend for one asset (exact host only)."""
        from ..core.coverage import target_trend

        args = request.args
        try:
            limit = int(args.get("limit", "20"))
        except ValueError:
            return (
                jsonify({"api": API_VERSION, "error": "limit must be an integer"}),
                400,
            )
        trend = target_trend(target_id, limit=limit)
        if trend is None:
            return jsonify({"api": API_VERSION, "error": "no such target"}), 404
        return jsonify(
            {
                "api": API_VERSION,
                "target": trend["target"],
                "freshness": trend["freshness"],
                "days_since_run": trend["days_since_run"],
                "summary": trend["summary"],
                "runs": trend["runs"],
            }
        )

    @app.get("/api/v1/targets/<int:target_id>/changes")
    def api_v1_target_changes(target_id: int) -> Any:
        """Named new/resolved findings between the two latest runs."""
        from ..core.coverage import target_changes

        args = request.args
        try:
            limit = int(args.get("limit", "100"))
        except ValueError:
            return (
                jsonify({"api": API_VERSION, "error": "limit must be an integer"}),
                400,
            )
        if limit < 1:
            return (
                jsonify({"api": API_VERSION, "error": "limit must be at least 1"}),
                400,
            )
        changes = target_changes(target_id, limit=limit)
        if changes is None:
            return jsonify({"api": API_VERSION, "error": "no such target"}), 404
        return jsonify(
            {
                "api": API_VERSION,
                "target": changes["target"],
                "from_run": changes["from_run"],
                "to_run": changes["to_run"],
                "summary": changes["summary"],
                "new": changes["new"],
                "resolved": changes["resolved"],
            }
        )

    @app.get("/api/v1/targets/drift")
    def api_v1_targets_drift() -> Any:
        """Portfolio-wide new/resolved finding drift (viewer-readable)."""
        from ..core.coverage import portfolio_drift

        args = request.args
        try:
            limit = int(args.get("limit", "100"))
        except ValueError:
            return (
                jsonify({"api": API_VERSION, "error": "limit must be an integer"}),
                400,
            )
        if limit < 1:
            return (
                jsonify({"api": API_VERSION, "error": "limit must be at least 1"}),
                400,
            )
        include_retired = str(args.get("include_retired", "")).lower() in (
            "1",
            "true",
            "yes",
        )
        include_unchanged = str(args.get("include_unchanged", "")).lower() in (
            "1",
            "true",
            "yes",
        )
        try:
            drift = portfolio_drift(
                include_retired=include_retired,
                include_unchanged=include_unchanged,
                limit=limit,
            )
        except Exception as exc:  # noqa: BLE001 - surface DB errors as 500
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
                ),
                500,
            )
        return jsonify(
            {
                "api": API_VERSION,
                "generated_at": drift["generated_at"],
                "summary": drift["summary"],
                "targets": drift["targets"],
            }
        )

    @app.patch("/api/v1/targets/<int:target_id>")
    def api_v1_target_update(target_id: int) -> Any:
        """Update inventory metadata (operator/admin)."""
        if not _targets_allowed():
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "target management requires operator privileges",
                    }
                ),
                403,
            )
        body = request.get_json(silent=True)
        if not isinstance(body, dict) or not body:
            return (
                jsonify({"api": API_VERSION, "error": "a non-empty JSON object is required"}),
                400,
            )
        from ..core.targets import update_target

        try:
            row = update_target(target_id, actor=_actor(), **body)
        except LookupError as exc:
            return jsonify({"api": API_VERSION, "error": str(exc)}), 404
        except (TypeError, ValueError) as exc:
            return jsonify({"api": API_VERSION, "error": str(exc)}), 400
        except Exception as exc:  # noqa: BLE001
            return (
                jsonify({"api": API_VERSION, "error": f"{type(exc).__name__}: {exc}"}),
                500,
            )
        return jsonify({"api": API_VERSION, "target": row})

    @app.delete("/api/v1/targets/<int:target_id>")
    def api_v1_target_delete(target_id: int) -> Any:
        """Delete an inventory row; runs are detached, findings are kept."""
        if not _targets_allowed():
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "target management requires operator privileges",
                    }
                ),
                403,
            )
        from ..core.targets import delete_target

        if not delete_target(target_id, actor=_actor()):
            return jsonify({"api": API_VERSION, "error": "no such target"}), 404
        return jsonify(
            {
                "api": API_VERSION,
                "id": target_id,
                "deleted": True,
                "runs": "detached",
                "findings": "kept",
            }
        )

    @app.get("/api/v1/findings/<finding_id>")
    def api_v1_finding(finding_id: str) -> Any:
        """One finding by id (includes evidence and raw module data)."""
        from ..core.findings import get_finding

        finding = get_finding(finding_id)
        if finding is None:
            return jsonify({"api": API_VERSION, "error": "no such finding"}), 404
        return jsonify({"api": API_VERSION, "finding": finding.to_dict()})

    @app.get("/api/v1/findings/<finding_id>/history")
    def api_v1_finding_history(finding_id: str) -> Any:
        """The audited triage timeline for one finding (newest first)."""
        from ..core.findings import get_finding

        if get_finding(finding_id) is None:
            return jsonify({"api": API_VERSION, "error": "no such finding"}), 404
        try:
            limit = int(request.args.get("limit", "50"))
        except ValueError:
            return api_error("limit must be an integer", 400)
        limit = max(1, min(limit, 500))
        events = _triage_history(finding_id, limit)
        return jsonify(
            {
                "api": API_VERSION,
                "id": finding_id,
                "count": len(events),
                "events": events,
            }
        )

    @app.post("/api/v1/findings/<finding_id>/triage")
    def api_v1_triage(finding_id: str) -> Any:
        """Triage one finding (operator/admin): status, tags and assignee.

        Status changes are validated against the workflow transitions, the
        change is audit-logged as ``findings.triage`` and the updated finding
        is returned.  An illegal transition is a 409; an unknown status or a
        malformed payload is a 400.
        """
        from ..core.findings import apply_triage, get_finding

        if get_finding(finding_id) is None:
            return jsonify({"api": API_VERSION, "error": "no such finding"}), 404
        payload, error = _parse_triage_body(request.get_json(silent=True) or {})
        if error is not None:
            return error
        assert payload is not None
        try:
            updated, errors = apply_triage(
                [finding_id],
                actor=_actor(),
                ip=request.remote_addr or "127.0.0.1",
                **payload,
            )
        except ValueError as exc:
            return jsonify({"api": API_VERSION, "error": str(exc)}), 400
        if not updated:
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": errors[0] if errors else "nothing was updated",
                        "details": errors,
                    }
                ),
                409,
            )
        updated_finding = get_finding(finding_id)
        if updated_finding is None:  # pragma: no cover - deleted concurrently
            return jsonify({"api": API_VERSION, "error": "finding disappeared"}), 404
        return jsonify(
            {
                "api": API_VERSION,
                "updated": updated,
                "warnings": errors,
                "finding": updated_finding.to_dict(),
            }
        )

    @app.post("/api/v1/findings/triage")
    def api_v1_triage_bulk() -> Any:
        """Triage several findings in one call (operator/admin).

        Per-finding problems (unknown ids, illegal transitions) are reported
        in ``errors`` while the rest are applied; ``updated`` counts the
        changes.  Nothing updated is a 409, mirroring the single-id route.
        """
        from ..core.findings import apply_triage

        body = request.get_json(silent=True) or {}
        ids = body.get("ids")
        if (
            not isinstance(ids, list)
            or not ids
            or not all(isinstance(item, str) and item for item in ids)
        ):
            return api_error("ids must be a non-empty list of finding ids", 400)
        if len(ids) > 500:
            return api_error("at most 500 ids per request", 400)
        payload, error = _parse_triage_body(body)
        if error is not None:
            return error
        assert payload is not None
        try:
            updated, errors = apply_triage(
                ids,
                actor=_actor(),
                ip=request.remote_addr or "127.0.0.1",
                **payload,
            )
        except ValueError as exc:
            return jsonify({"api": API_VERSION, "error": str(exc)}), 400
        if not updated:
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": errors[0] if errors else "nothing was updated",
                        "details": errors,
                    }
                ),
                409,
            )
        return jsonify(
            {
                "api": API_VERSION,
                "requested": len(ids),
                "updated": updated,
                "errors": errors,
            }
        )

    @app.get("/api/v1/jobs")
    def api_v1_jobs() -> Any:
        """Versioned alias of the job list."""
        return jsonify(
            {
                "api": API_VERSION,
                "stats": get_job_manager().stats(),
                "jobs": [job.snapshot() for job in get_job_manager().list()],
            }
        )

    @app.get("/api/v1/jobs/<job_id>")
    def api_v1_job(job_id: str) -> Any:
        """Versioned alias of one job snapshot (output included)."""
        job = get_job_manager().get(job_id)
        if job is None:
            return jsonify({"api": API_VERSION, "error": "no such job"}), 404
        return jsonify({"api": API_VERSION, "job": job.snapshot()})

    @app.get("/api/jobs/<job_id>/stream")
    @app.get("/api/v1/jobs/<job_id>/stream")
    def job_stream(job_id: str) -> Any:
        """Follow a job as Server-Sent Events (``output``, ``status``, ``end``).

        The stream replays everything captured so far, then polls until the
        job reaches ``FINISHED_STATES``.  It is read-only and follows the same
        auth rules as the other job endpoints.
        """
        job = get_job_manager().get(job_id)
        if job is None:
            return api_error("no such job", 404)

        def events() -> Any:
            sent = 0
            last_status: str | None = None
            started = time.time()
            yield "retry: 1000\n\n"
            while True:
                snapshot = job.snapshot()
                lines = snapshot["output"]
                if len(lines) > sent:
                    for index in range(sent, len(lines)):
                        yield (
                            "event: output\n"
                            "data: "
                            + json.dumps({"index": index, "line": lines[index]})
                            + "\n\n"
                        )
                    sent = len(lines)
                if snapshot["status"] != last_status:
                    last_status = snapshot["status"]
                    state = {
                        key: snapshot[key]
                        for key in (
                            "id",
                            "command",
                            "status",
                            "exit_code",
                            "error",
                            "finished_at",
                        )
                    }
                    yield (
                        "event: status\ndata: "
                        + json.dumps(state)
                        + "\n\n"
                    )
                if last_status in FINISHED_STATES:
                    yield "event: end\ndata: {}\n\n"
                    return
                if time.time() - started > _STREAM_TIMEOUT:
                    yield "event: timeout\ndata: {}\n\n"
                    return
                time.sleep(_STREAM_INTERVAL)

        return Response(
            stream_with_context(events()),
            mimetype="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
            },
        )

    @app.get("/findings")
    def findings_page() -> Any:
        """Browser view of the findings table with filters and paging.

        Read-only for viewers; operators/admins get per-row triage controls
        that call the JSON API.  The page is server-rendered so it works
        without JavaScript for browsing.
        """
        from ..core.findings import (
            SEVERITIES,
            STATUSES,
            count_findings,
            load_findings,
            summarize_findings,
        )

        args = request.args
        try:
            limit = int(args.get("limit", "25"))
            offset = int(args.get("offset", "0"))
        except ValueError:
            limit, offset = 25, 0
        limit = max(1, min(limit, 200))
        offset = max(0, offset)
        run_id, run_error = _parse_run_id(args.get("run_id"))
        filters: dict[str, Any] = {
            "severity": args.get("severity") or None,
            "status": args.get("status") or None,
            "module": args.get("module") or None,
            "target": args.get("target") or None,
            "tag": args.get("tag") or None,
            "assignee": args.get("assignee") or None,
            "run_id": run_id,
        }
        page_error = run_error or ""
        try:
            findings = load_findings(**filters, limit=limit, offset=offset)
            total = count_findings(**filters)
        except Exception as exc:  # noqa: BLE001 - render the page with an error
            findings, total = [], 0
            page_error = f"{type(exc).__name__}: {exc}"
        overview: dict[str, Any] | None = None
        try:
            overview = summarize_findings()
        except Exception:  # noqa: BLE001 - the dashboard is decorative
            overview = None
        query: dict[str, Any] = {
            key: value for key, value in filters.items() if value
        }
        export_query: dict[str, Any] = dict(query)
        query["limit"] = limit
        return render_template(
            "findings.html",
            findings=[finding.to_dict() for finding in findings],
            total=total,
            offset=offset,
            limit=limit,
            filters=filters,
            query=query,
            export_query=export_query,
            severities=SEVERITIES,
            statuses=STATUSES,
            overview=overview,
            can_triage=_role() in (None, "admin", "operator"),
            can_audit=_can_audit(),
            auth_role=_role(),
            auth_user=getattr(g, "sx_username", None) if auth else None,
            prev_offset=max(0, offset - limit),
            next_offset=offset + limit,
            has_prev=offset > 0,
            has_next=offset + limit < total,
            page_error=page_error,
        )

    @app.get("/findings/<finding_id>")
    def finding_detail(finding_id: str) -> Any:
        """One finding with its evidence, remediation and triage timeline."""
        from ..core.findings import STATUSES, get_finding

        finding = get_finding(finding_id)
        if finding is None:
            return (
                render_template(
                    "not_found.html",
                    message="No finding with that id.",
                    auth_role=_role(),
                    auth_user=getattr(g, "sx_username", None) if auth else None,
                ),
                404,
            )
        return render_template(
            "finding_detail.html",
            finding=finding.to_dict(),
            history=_triage_history(finding_id, 50),
            statuses=STATUSES,
            can_triage=_role() in (None, "admin", "operator"),
            can_audit=_can_audit(),
            auth_role=_role(),
            auth_user=getattr(g, "sx_username", None) if auth else None,
        )

    @app.get("/runs")
    def runs_page() -> Any:
        """Browser view of the generic run ledger (read-only)."""
        from ..core.runs import (
            RUN_STATUSES,
            count_runs,
            list_runs,
            storage_stats,
        )

        args = request.args
        try:
            limit = int(args.get("limit", "25"))
            offset = int(args.get("offset", "0"))
        except ValueError:
            limit, offset = 25, 0
        limit = max(1, min(limit, 200))
        offset = max(0, offset)
        status = args.get("status") or None
        page_error = ""
        if status and status not in RUN_STATUSES:
            page_error = f"unknown run status {status!r}"
            status = None
        filters: dict[str, Any] = {
            "module": args.get("module") or None,
            "target": args.get("target") or None,
            "status": status,
        }
        storage = None
        try:
            runs = list_runs(**filters, limit=limit, offset=offset)
            total = count_runs(**filters)
            storage = storage_stats()
        except Exception as exc:  # noqa: BLE001 - render the page with an error
            runs, total = [], 0
            page_error = f"{type(exc).__name__}: {exc}"
        query: dict[str, Any] = {
            key: value for key, value in filters.items() if value
        }
        query["limit"] = limit
        return render_template(
            "runs.html",
            runs=runs,
            total=total,
            storage=storage,
            offset=offset,
            limit=limit,
            filters=filters,
            query=query,
            statuses=RUN_STATUSES,
            can_audit=_can_audit(),
            auth_role=_role(),
            auth_user=getattr(g, "sx_username", None) if auth else None,
            prev_offset=max(0, offset - limit),
            next_offset=offset + limit,
            has_prev=offset > 0,
            has_next=offset + limit < total,
            page_error=page_error,
        )

    @app.get("/runs/<int:run_id>")
    def run_detail(run_id: int) -> Any:
        """One run with its metadata and produced findings."""
        from ..core.findings import count_findings, load_findings
        from ..core.runs import get_run

        run = get_run(run_id)
        if run is None:
            return (
                render_template(
                    "not_found.html",
                    message="No run with that id.",
                    auth_role=_role(),
                    auth_user=getattr(g, "sx_username", None) if auth else None,
                ),
                404,
            )
        findings = load_findings(run_id=run_id, limit=200)
        total = count_findings(run_id=run_id)
        return render_template(
            "run_detail.html",
            run=run,
            findings=[finding.to_dict() for finding in findings],
            total=total,
            can_audit=_can_audit(),
            auth_role=_role(),
            auth_user=getattr(g, "sx_username", None) if auth else None,
        )

    @app.get("/workflows")
    def workflows_page() -> Any:
        """Browser view of workflow profiles and validation status."""
        from ..modules.automation import list_profiles

        entries = list_profiles()
        return render_template(
            "workflows.html",
            workflows=entries,
            can_manage=_automation_allowed(),
            can_audit=_can_audit(),
            auth_role=_role(),
            auth_user=getattr(g, "sx_username", None) if auth else None,
        )

    @app.get("/schedules")
    def schedules_page() -> Any:
        """Browser view and small management surface for schedules."""
        from ..core.workflows import list_schedules
        from ..modules.automation import list_profiles

        try:
            schedules = list_schedules()
            page_error = ""
        except Exception as exc:  # noqa: BLE001 - render the page with an error
            schedules = []
            page_error = f"{type(exc).__name__}: {exc}"
        return render_template(
            "schedules.html",
            schedules=schedules,
            workflows=list_profiles(),
            can_manage=_automation_allowed(),
            can_audit=_can_audit(),
            auth_role=_role(),
            auth_user=getattr(g, "sx_username", None) if auth else None,
            page_error=page_error,
        )

    @app.get("/targets")
    def targets_page() -> Any:
        """Browser view and small management surface for the inventory."""
        from ..core.findings import SEVERITIES
        from ..core.targets import TARGET_STATUSES, count_targets, list_targets

        args = request.args
        try:
            limit = int(args.get("limit", "50"))
            offset = int(args.get("offset", "0"))
        except ValueError:
            limit, offset = 50, 0
        limit = max(1, min(limit, 200))
        offset = max(0, offset)
        status = args.get("status") or None
        criticality = args.get("criticality") or None
        page_error = ""
        if status and status not in TARGET_STATUSES:
            page_error = f"unknown target status {status!r}"
            status = None
        if criticality and criticality not in SEVERITIES:
            page_error = f"unknown criticality {criticality!r}"
            criticality = None
        filters = {
            "status": status,
            "criticality": criticality,
            "tag": args.get("tag") or None,
            "search": args.get("search") or None,
        }
        try:
            targets = list_targets(**filters, limit=limit, offset=offset)
            total = count_targets(**filters)
        except Exception as exc:  # noqa: BLE001 - render the page with an error
            targets, total = [], 0
            page_error = f"{type(exc).__name__}: {exc}"
        query: dict[str, Any] = {
            key: value for key, value in filters.items() if value
        }
        query["limit"] = limit
        try:
            from ..core.coverage import inventory_summary

            summary: dict[str, Any] | None = inventory_summary()
        except Exception:  # noqa: BLE001 - coverage is optional on this page
            summary = None
        try:
            from ..core.coverage import portfolio_drift

            drift: dict[str, Any] | None = portfolio_drift(limit=10)
        except Exception:  # noqa: BLE001 - drift is optional on this page
            drift = None
        return render_template(
            "targets.html",
            targets=targets,
            total=total,
            summary=summary,
            drift=drift,
            offset=offset,
            limit=limit,
            filters=filters,
            query=query,
            statuses=TARGET_STATUSES,
            severities=SEVERITIES,
            can_manage=_targets_allowed(),
            can_audit=_can_audit(),
            auth_role=_role(),
            auth_user=getattr(g, "sx_username", None) if auth else None,
            prev_offset=max(0, offset - limit),
            next_offset=offset + limit,
            has_prev=offset > 0,
            has_next=offset + limit < total,
            page_error=page_error,
        )

    @app.get("/targets/<int:target_id>")
    def target_detail_page(target_id: int) -> Any:
        """Drill-down for one inventory asset (exact-host matching)."""
        from ..core.coverage import target_changes, target_profile, target_trend

        profile = target_profile(target_id)
        if profile is None:
            return "no such target", 404
        row = profile["target"]
        return render_template(
            "target_detail.html",
            target=row,
            risk_score=profile["risk_score"],
            freshness=profile["freshness"],
            days_since_run=profile["days_since_run"],
            trend=target_trend(target_id),
            changes=target_changes(target_id),
            findings=profile["findings"],
            runs=profile["runs"],
            schedules=profile["schedules"],
            can_manage=_targets_allowed(),
            can_audit=_can_audit(),
            auth_role=_role(),
            auth_user=getattr(g, "sx_username", None) if auth else None,
        )

    @app.get("/api/v1/audit")
    def api_v1_audit() -> Any:
        """Recent audit events and chain verification (operator/admin)."""
        if not _can_audit():
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": "audit history requires operator privileges",
                    }
                ),
                403,
            )
        try:
            limit = int(request.args.get("limit", "100"))
        except ValueError:
            return api_error("limit must be an integer", 400)
        limit = max(1, min(limit, 500))
        view = _audit_view(
            request.args.get("action") or "",
            request.args.get("user") or "",
            limit,
        )
        return jsonify(
            {
                "api": API_VERSION,
                "verify": {
                    "ok": view["verify_ok"],
                    "message": view["verify_message"],
                    "entries": view["verify_entries"],
                },
                "count": view["total"],
                "entries": view["entries"],
            }
        )

    @app.get("/audit")
    def audit_page() -> Any:
        """Read-only audit trail with chain verification and filters."""
        role = _role()
        user_name = getattr(g, "sx_username", None) if auth else None
        if not _can_audit():
            return (
                render_template(
                    "forbidden.html",
                    message="Audit history requires operator privileges.",
                    auth_role=role,
                    auth_user=user_name,
                ),
                403,
            )
        try:
            limit = int(request.args.get("limit", "100"))
        except ValueError:
            limit = 100
        limit = max(1, min(limit, 500))
        action = request.args.get("action") or ""
        user_filter = request.args.get("user") or ""
        view = _audit_view(action, user_filter, limit)
        return render_template(
            "audit.html",
            action=action,
            user_filter=user_filter,
            limit=limit,
            can_audit=True,
            auth_role=role,
            auth_user=user_name,
            **view,
        )

    @app.get("/")
    def index() -> str:
        from .auth import visible_forms

        role = _role()
        return render_template(
            "index.html",
            forms=visible_forms(role, FORMS),
            can_audit=_can_audit(),
            auth_role=role,
            auth_user=getattr(g, "sx_username", None) if auth else None,
        )

    @app.get("/api/exploits")
    def api_exploits() -> Any:
        code, out = run_cli_args(["exploit", "--list", "--json"])
        payload = _maybe_json(out)
        if payload is None:
            return jsonify({"exit_code": code, "output": out})
        return jsonify({"exit_code": code, "result": payload})

    @app.post("/api/run")
    def api_run() -> Any:
        body = request.get_json(silent=True) or {}
        command = str(body.get("command", ""))
        if command not in ALLOWED_COMMANDS:
            return api_error(f"unknown command '{command}'", 400)
        denied = _dispatch_allowed(command)
        if denied:
            return api_error(denied, 403)
        try:
            argv = prepare_argv(
                command,
                body.get("options") or {},
                str(body.get("extra_args") or ""),
                _role(),
            )
        except PermissionError as exc:
            return api_error(str(exc), 403)
        except ValueError as exc:
            return api_error(str(exc), 400)

        code, out = run_cli_args(argv)
        payload = _maybe_json(out)
        response: dict[str, Any] = {
            "command": command,
            "argv": argv,
            "exit_code": code,
            "output": out,
        }
        if payload is not None and isinstance(payload, dict):
            response["result"] = payload
        return jsonify(response)

    @app.post("/api/jobs")
    def api_job_start() -> Any:
        """Submit a whitelisted CLI action as a background job."""
        body = request.get_json(silent=True) or {}
        command = str(body.get("command", ""))
        if command not in ALLOWED_COMMANDS:
            return api_error(f"unknown command '{command}'", 400)
        denied = _dispatch_allowed(command)
        if denied:
            return api_error(denied, 403)
        try:
            argv = prepare_argv(
                command,
                body.get("options") or {},
                str(body.get("extra_args") or ""),
                _role(),
            )
        except PermissionError as exc:
            return api_error(str(exc), 403)
        except ValueError as exc:
            return api_error(str(exc), 400)

        job = get_job_manager().start(command, argv)
        return jsonify(job.snapshot()), 202

    @app.get("/api/jobs")
    def api_job_list() -> Any:
        """List recent jobs (newest first, compact view)."""
        return jsonify([job.snapshot() for job in get_job_manager().list()])

    @app.get("/api/jobs/<job_id>")
    def api_job_get(job_id: str) -> Any:
        """Full snapshot of one job (for polling live output)."""
        job = get_job_manager().get(job_id)
        if job is None:
            return api_error(f"no such job '{job_id}'", 404)
        return jsonify(job.snapshot())

    @app.post("/api/jobs/<job_id>/cancel")
    def api_job_cancel(job_id: str) -> Any:
        """Cancel a queued job or flag a running one for abort."""
        job = get_job_manager().get(job_id)
        if job is None:
            return api_error(f"no such job '{job_id}'", 404)
        cancelled = get_job_manager().cancel(job_id)
        if cancelled:
            try:
                from ..core.audit import log_event

                log_event(
                    user=_actor(),
                    action="jobs.cancel",
                    details=f"job={job_id} command={job.command}",
                    ip=request.remote_addr or "127.0.0.1",
                )
            except Exception:  # noqa: BLE001 - auditing is best effort
                pass
        return jsonify({"id": job_id, "cancelled": bool(cancelled)})

    # -- multi-handler sessions (interactive) ------------------------------------

    @app.get("/api/listener")
    def api_listener_status() -> Any:
        """Current multi-handler state."""
        return jsonify(get_exploit_manager().listener_status())

    @app.post("/api/listener")
    def api_listener_start() -> Any:
        """Start (or rebind) the process-wide reverse-shell handler."""
        body = request.get_json(silent=True) or {}
        raw = body.get("lport")
        if raw in (None, ""):
            raw = 4444
        try:
            lport = int(raw)
        except (TypeError, ValueError):
            return api_error("lport must be a number 1-65535", 400)
        if not (1 <= lport <= 65535):
            return api_error("lport must be 1-65535", 400)
        lhost = str(body.get("lhost") or "0.0.0.0")
        manager = get_exploit_manager()
        sessions = manager.sessions
        if (sessions.lhost, sessions.lport) != (lhost, lport):
            manager = get_exploit_manager(lhost, lport, force_new=True)
        try:
            return jsonify(manager.start_listener())
        except RuntimeError as exc:
            return api_error(str(exc), 400)

    @app.delete("/api/listener")
    def api_listener_stop() -> Any:
        """Stop the handler and close every session."""
        get_exploit_manager().stop_listener()
        return jsonify({"stopped": True})

    @app.get("/api/sessions")
    def api_sessions_list() -> Any:
        """List sessions (include closed ones with ?include_closed=1)."""
        include_closed = request.args.get("include_closed", "") in ("1", "true", "yes")
        return jsonify(get_exploit_manager().list_sessions(include_closed))

    @app.post("/api/sessions")
    def api_sessions_bind_connect() -> Any:
        """Attach a session to a bind shell on a target (bind payloads)."""
        body = request.get_json(silent=True) or {}
        host = str(body.get("host") or "")
        try:
            port = int(body.get("port") or 0)
        except (TypeError, ValueError):
            return api_error("port must be a number 1-65535", 400)
        if not host:
            return api_error("host is required", 400)
        try:
            session = get_exploit_manager().connect_bind(host, port)
        except (ConnectionError, ValueError) as exc:
            return api_error(str(exc), 400)
        return jsonify(session.snapshot()), 201

    @app.get("/api/session/<int:session_id>")
    def api_session_detail(session_id: int) -> Any:
        """One session's snapshot plus its recent I/O transcript."""
        manager = get_exploit_manager()
        session = manager.sessions.get_session(session_id)
        if session is None:
            return api_error(f"no such session '{session_id}'", 404)
        data = session.snapshot()
        data["transcript"] = session.transcript()
        return jsonify(data)

    @app.post("/api/session/<int:session_id>/run")
    def api_session_run(session_id: int) -> Any:
        """Send one command to a session and return its output."""
        body = request.get_json(silent=True) or {}
        command = str(body.get("command") or "").strip()
        if not command:
            return api_error("command is required", 400)
        try:
            timeout = float(body.get("timeout") or 5.0)
        except (TypeError, ValueError):
            return api_error("timeout must be a number", 400)
        try:
            output = get_exploit_manager().interact(
                session_id, command, timeout=timeout
            )
        except KeyError as exc:
            return api_error(str(exc), 404)
        except ConnectionError as exc:
            return (
                jsonify(
                    {
                        "api": API_VERSION,
                        "error": str(exc),
                        "session_alive": False,
                    }
                ),
                409,
            )
        return jsonify({"session_id": session_id, "command": command, "output": output})

    @app.post("/api/session/<int:session_id>/close")
    def api_session_close(session_id: int) -> Any:
        """Close one session."""
        closed = get_exploit_manager().close_session(session_id)
        return jsonify({"session_id": session_id, "closed": closed})

    return app


def build_argv(command: str, options: dict[str, Any]) -> list[str]:
    """Translate form *options* into CLI arguments for *command*.

    Positional values (subcommand names, primary inputs) are placed directly
    after the command so argparse subparsers accept them.

    ``select`` fields are validated against their declared options and empty
    values fall back to the field default, so a hand-crafted request cannot
    inject an arbitrary sub-command.
    """
    argv: list[str] = []
    positional: list[str] = []
    spec = {field["flag"]: field for field in FORMS[command]}

    # Fail fast on missing required fields so the GUI reports a clear 400
    # instead of a confusing CLI error inside a 202-accepted job.
    for flag, field in spec.items():
        key = flag.lstrip("-_").replace("-", "_")
        if field.get("required") and not str(options.get(key) or "").strip():
            raise ValueError(f"missing required option '{flag}' ({field['label']})")

    for flag, field in spec.items():
        key = flag.lstrip("-_").replace("-", "_")
        value = options.get(key)
        if field["kind"] == "bool":
            if value:
                argv.append(flag)
            continue
        if value in (None, ""):
            default = field.get("default")
            if default in (None, ""):
                continue
            value = default
        text_value = str(value).strip()
        if field["kind"] == "select":
            options_list = field.get("options") or []
            if options_list and text_value not in options_list:
                raise ValueError(
                    f"invalid value for '{field['label']}': {text_value!r} "
                    f"(allowed: {', '.join(str(o) for o in options_list)})"
                )
        if field.get("positional"):
            positional.append(text_value)
        elif field.get("split"):
            # repeatable option: one flag per whitespace-separated value
            for part in text_value.split():
                argv.extend([flag, part])
        else:
            argv.extend([flag, text_value])

    return [command, *positional, *argv]


def allowed_flags(command: str) -> set[str]:
    """Return the option strings the CLI accepts for *command*.

    Used to validate free-text "extra args" so a request cannot smuggle
    options the command does not support.
    """
    import argparse

    from ..cli.main import build_parser

    try:
        parser = build_parser()
    except Exception:  # noqa: BLE001 - defensive: no parser, no extra flags
        return set()

    sub = None
    flags: set[str] = set()
    for action in parser._actions:  # noqa: SLF001 - argparse has no public API
        if isinstance(action, argparse._SubParsersAction):
            sub = action.choices.get(command)
            if sub is not None:
                break
    # global flags (--verbose, --config, ...) apply to every command
    for act in parser._actions:  # noqa: SLF001
        flags.update(getattr(act, "option_strings", []))
    if sub is None:
        return flags

    def collect(target: Any) -> None:
        for act in target._actions:  # noqa: SLF001
            flags.update(getattr(act, "option_strings", []))
            if isinstance(act, argparse._SubParsersAction):
                for sub_parser in act.choices.values():
                    collect(sub_parser)

    collect(sub)
    return flags


def validate_extra_args(command: str, extra: str) -> list[str]:
    """Validate free-text extra arguments against the command's own flags.

    Only flags the CLI actually defines for *command* are accepted, so a
    request cannot smuggle in options the command does not support.  Values
    are passed through unchanged (the CLI validates them again).
    """
    tokens = shlex.split(extra)
    if not tokens:
        return []
    allowed = allowed_flags(command)
    for token in tokens:
        if not token.startswith("-"):
            continue
        name = token.split("=", 1)[0]
        if allowed and name not in allowed:
            raise ValueError(f"unsupported option '{name}' for '{command}'")
    return tokens


def prepare_argv(
    command: str,
    options: dict[str, Any],
    extra_args: str = "",
    role: str | None = None,
) -> list[str]:
    """Build the CLI argv for a GUI request, applying the role policy.

    * ``select`` values are validated against their declared options.
    * free-text ``extra_args`` are only accepted for operator/admin and only
      when every flag is one the CLI actually defines for the command - a
      viewer therefore cannot turn the console into a file-read or
      brute-force primitive.
    * a viewer may only use the offline ``password`` sub-actions.

    Raises:
        ValueError: when the request is not allowed; the caller answers 400
            (bad input) or 403 (not permitted).
    """
    argv = build_argv(command, options)

    if role is not None and role not in ("admin", "operator"):
        if extra_args and extra_args.strip():
            raise PermissionError("extra arguments are not available for this role")
        _check_viewer_subaction(role, command, argv)

    extra = str(extra_args or "").strip()
    if extra:
        argv.extend(validate_extra_args(command, extra))
    return argv


def _check_viewer_subaction(role: str, command: str, argv: list[str]) -> None:
    """Restrict a viewer to the offline sub-actions of a command."""
    from .auth import viewer_subactions

    allowed = viewer_subactions(command)
    if allowed is None:
        return  # no sub-action policy for this command
    action = argv[1] if len(argv) > 1 else ""
    if action and action not in allowed:
        raise PermissionError(
            f"role '{role}' may not use '{command} {action}'; "
            f"allowed actions: {', '.join(sorted(allowed))}"
        )


def run(
    host: str = "127.0.0.1",
    port: int = 5000,
    open_browser: bool = True,
    auth: bool = False,
    admin_password: str | None = None,
    vault_password: str | None = None,
    tls_cert: str | None = None,
    tls_key: str | None = None,
) -> None:
    """Start the web GUI server (blocking).

    Args:
        auth: Enable JWT/RBAC login + CSRF protection (see
            :mod:`sentinelsx.web.auth`).
        admin_password: Bootstrap password for the first admin account
            (a random one is generated and printed when omitted).
        vault_password: Master password to read ``jwt_secret`` from the vault
            (falls back to the local ``config/jwt.key`` key file).
        tls_cert/tls_key: Serve HTTPS with this certificate/key pair.
    """
    import threading
    import webbrowser

    scheme = "https" if tls_cert and tls_key else "http"
    url = f"{scheme}://{host}:{port}"
    print(f"SentinelsX web GUI running at {url}  (Ctrl+C to stop)")
    if open_browser:

        def _open() -> None:
            try:
                webbrowser.open(url)
            except Exception:  # noqa: BLE001 - browser is best-effort
                pass

        threading.Timer(1.0, _open).start()

    ssl_context = (tls_cert, tls_key) if (tls_cert and tls_key) else None
    if auth:
        from ..core.auth import resolve_jwt_secret
        from .auth import AuthConfig

        secret = resolve_jwt_secret(vault_password)
        app = create_app(
            auth=AuthConfig(
                jwt_secret=secret,
                admin_password=admin_password,
                # Only mark cookies Secure when the GUI is actually served
                # over TLS; on plain http://127.0.0.1 the browser would drop
                # them and login would silently fail.
                secure_cookies=ssl_context is not None,
            )
        )
    else:
        app = create_app()
    # The console is the long-running host for persisted schedules. CLI-only
    # installations can use `sentinelsx schedule daemon` instead.
    start_scheduler()
    try:
        if ssl_context is not None:
            app.run(host=host, port=port, debug=False, ssl_context=ssl_context)
        else:
            app.run(host=host, port=port, debug=False)
    finally:
        shutdown_scheduler()


def _maybe_json(text: str) -> Any:
    """Parse *text* as JSON, returning ``None`` when it is not JSON."""
    import json

    stripped = text.strip()
    if not stripped or stripped[0] not in "[{":
        return None
    try:
        return json.loads(stripped)
    except json.JSONDecodeError:
        return None
