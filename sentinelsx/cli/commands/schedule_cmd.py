"""Schedule CLI command (``sentinelsx schedule``).

Persisted workflow schedules live in the database (schema v8) and are executed
by ``sentinelsx schedule daemon`` or by the web console.  This command manages
the rows; ``schedule run`` executes one immediately for testing.
"""

from __future__ import annotations

import re
import time
from pathlib import Path

from .._console import console, error, print_json, print_table, section, success, warn

_DAILY_RE = re.compile(r"^([01]?\d|2[0-3]):([0-5]\d)$")


def add_parser(subparsers) -> None:
    """Register the ``schedule`` subcommand."""
    parser = subparsers.add_parser(
        "schedule",
        help="manage recurring workflow schedules",
        description=(
            "Create, list, pause or run persistent workflow schedules. The "
            "scheduler daemon (or the web console) executes enabled schedules; "
            "schedules store a snapshot of the profile so later edits do not "
            "change them silently."
        ),
    )
    action = parser.add_subparsers(dest="action", required=True, metavar="ACTION")

    listing = action.add_parser("list", help="list schedules")
    listing.add_argument("--json", action="store_true")
    listing.set_defaults(func=run, schedule_action="list")

    show = action.add_parser("show", help="show one schedule")
    show.add_argument("--id", type=int, required=True, dest="schedule_id")
    show.add_argument("--json", action="store_true")
    show.set_defaults(func=run, schedule_action="show")

    add = action.add_parser("add", help="create a recurring schedule")
    _source_args(add)
    add.add_argument(
        "--name",
        help="schedule name (default: the workflow name)",
    )
    add.add_argument(
        "--target",
        help="override the target of every target-taking step",
    )
    add.add_argument(
        "--scope",
        metavar="PATH",
        help="engagement scope YAML; every target step must be authorised",
    )
    trigger = add.add_mutually_exclusive_group(required=True)
    trigger.add_argument(
        "--daily",
        metavar="HH:MM",
        help="run every day at this local time",
    )
    trigger.add_argument(
        "--interval",
        type=int,
        metavar="MINUTES",
        help="run every N minutes (1-10080)",
    )
    add.add_argument(
        "--no-persist",
        action="store_true",
        help="do not save step findings (still records the workflow run)",
    )
    add.add_argument(
        "--disabled",
        action="store_true",
        help="create the schedule paused",
    )
    add.add_argument("--json", action="store_true")
    add.set_defaults(func=run, schedule_action="add")

    remove = action.add_parser("remove", help="delete a schedule")
    remove.add_argument("--id", type=int, required=True, dest="schedule_id")
    remove.add_argument("--json", action="store_true")
    remove.set_defaults(func=run, schedule_action="remove")

    for name, text in (("enable", "resume"), ("disable", "pause")):
        change = action.add_parser(name, help=f"{text} a schedule")
        change.add_argument("--id", type=int, required=True, dest="schedule_id")
        change.add_argument("--json", action="store_true")
        change.set_defaults(func=run, schedule_action=name)

    immediate = action.add_parser("run", help="execute a schedule immediately")
    immediate.add_argument("--id", type=int, required=True, dest="schedule_id")
    immediate.add_argument("--json", action="store_true")
    immediate.set_defaults(func=run, schedule_action="run")

    daemon = action.add_parser("daemon", help="run the scheduler until interrupted")
    daemon.set_defaults(func=run, schedule_action="daemon")


def _source_args(parser) -> None:
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--profile",
        metavar="NAME",
        default=None,
        help="profile under data/profiles (default: full-assessment)",
    )
    source.add_argument("--file", metavar="PATH", help="path to a workflow YAML file")


def run(args) -> int:
    """Dispatch the schedule action and return an exit code."""
    action = getattr(args, "schedule_action", None)
    if action == "list":
        return _list(args)
    if action == "show":
        return _show(args)
    if action == "add":
        return _add(args)
    if action == "remove":
        return _remove(args)
    if action in ("enable", "disable"):
        return _toggle(args, enabled=action == "enable")
    if action == "run":
        return _run_now(args)
    if action == "daemon":
        return _daemon(args)
    error("unknown schedule action")
    return 2


def _load_workflow(args):
    from ...modules.automation import AutomationManager, Workflow

    if getattr(args, "file", None):
        path = Path(args.file)
        if not path.is_file():
            raise ValueError(f"workflow file not found: {path}")
        return Workflow.load(path)
    name = getattr(args, "profile", None) or "full-assessment"
    return AutomationManager().load_profile(name)


def _parse_daily(value: str) -> tuple[int, int]:
    match = _DAILY_RE.fullmatch(str(value).strip())
    if not match:
        raise ValueError("--daily must use HH:MM (for example 02:30)")
    return int(match.group(1)), int(match.group(2))


def _short(value: str | None) -> str:
    return (value or "")[:16].replace("T", " ") or "-"


def _actor() -> str:
    import os

    return os.environ.get("USERNAME") or os.environ.get("USER") or "cli"


def _list(args) -> int:
    from ...core.workflows import list_schedules

    rows = list_schedules()
    if args.json:
        print_json({"schedules": rows, "count": len(rows)})
        return 0
    section("Workflow schedules")
    if not rows:
        console.print(
            "[dim]no schedules yet - create one with "
            "`sentinelsx schedule add --daily 02:00`[/dim]"
        )
        return 0
    print_table(
        ["id", "name", "profile", "trigger", "target", "enabled", "last", "next"],
        [
            (
                row["id"],
                row["name"],
                row["profile"],
                row["trigger"],
                row["target"] or "-",
                "yes" if row["enabled"] else "no",
                (row["last_status"] or "-")
                + (f" @ {_short(row['last_run_at'])}" if row["last_run_at"] else ""),
                _short(row["next_run"]),
            )
            for row in rows
        ],
    )
    console.print(
        "[dim]execute scheduled jobs with `sentinelsx schedule daemon` "
        "or the web console[/dim]"
    )
    return 0


def _show(args) -> int:
    from ...core.workflows import get_schedule

    row = get_schedule(int(args.schedule_id))
    if row is None:
        error(f"no schedule with id {args.schedule_id}")
        return 1
    if args.json:
        print_json(row)
        return 0
    section(f"Schedule #{row['id']} {row['name']}")
    for key in (
        "profile",
        "target",
        "scope",
        "trigger",
        "persist",
        "enabled",
        "created_at",
        "updated_at",
        "last_run_at",
        "last_run_id",
        "last_status",
        "last_error",
        "next_run",
    ):
        console.print(f"[bold]{key}[/bold]: {row.get(key) if row.get(key) not in (None, '') else '-'}")
    return 0


def _add(args) -> int:
    from ...core.workflows import create_schedule
    from .._errors import exit_code_for

    try:
        workflow = _load_workflow(args)
        name = args.name or workflow.name
        if args.daily is not None:
            hour, minute = _parse_daily(args.daily)
            row = create_schedule(
                name,
                workflow,
                trigger_type="daily",
                hour=hour,
                minute=minute,
                target=args.target,
                scope=args.scope,
                persist=not args.no_persist,
                enabled=not args.disabled,
                actor=_actor(),
            )
        else:
            row = create_schedule(
                name,
                workflow,
                trigger_type="interval",
                interval_minutes=int(args.interval),
                target=args.target,
                scope=args.scope,
                persist=not args.no_persist,
                enabled=not args.disabled,
                actor=_actor(),
            )
    except ValueError as exc:
        error(str(exc))
        return 2
    except (OSError, LookupError) as exc:
        error(str(exc))
        return 1
    except Exception as exc:  # noqa: BLE001 - scope refusals and DB failures
        error(str(exc))
        return exit_code_for(exc)
    if args.json:
        print_json(row)
    else:
        success(
            f"schedule #{row['id']} {row['name']!r} created "
            f"({row['trigger']}; target={row['target'] or 'profile default'})"
        )
        if not row["enabled"]:
            warn("schedule is paused; enable it with `schedule enable --id`")
        console.print(
            "[dim]run `sentinelsx schedule daemon` (or start the web console) "
            "to execute schedules[/dim]"
        )
    return 0


def _remove(args) -> int:
    from ...core.workflows import delete_schedule

    if not delete_schedule(int(args.schedule_id), actor=_actor()):
        error(f"no schedule with id {args.schedule_id}")
        return 1
    if args.json:
        print_json({"id": int(args.schedule_id), "deleted": True})
    else:
        success(f"schedule #{args.schedule_id} deleted")
    return 0


def _toggle(args, *, enabled: bool) -> int:
    from ...core.workflows import set_schedule_enabled

    try:
        row = set_schedule_enabled(
            int(args.schedule_id), enabled, actor=_actor()
        )
    except LookupError as exc:
        error(str(exc))
        return 1
    if args.json:
        print_json(row)
    else:
        success(
            f"schedule #{row['id']} {'enabled' if enabled else 'paused'}"
        )
    return 0


def _run_now(args) -> int:
    from ...core.workflows import run_schedule
    from .._errors import exit_code_for

    try:
        result = run_schedule(
            int(args.schedule_id), actor=_actor(), persist=None
        )
    except LookupError as exc:
        error(str(exc))
        return 1
    except ValueError as exc:
        error(str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001 - runtime failures
        error(f"scheduled workflow failed: {exc}")
        return exit_code_for(exc)
    if args.json:
        print_json(result)
    else:
        success(
            f"schedule #{args.schedule_id} finished "
            f"(run #{result['run_id'] or '-'}, "
            f"{result['findings_saved']} finding(s) saved)"
        )
        for item in result.get("errors") or []:
            warn(item)
    return 0 if not result.get("errors") else 1


def _daemon(args) -> int:
    from ...core.workflows import list_schedules
    from ...modules.automation import Scheduler

    scheduler = Scheduler()
    try:
        scheduler.start()
        enabled = len(list_schedules(enabled_only=True))
        success(f"scheduler running ({enabled} enabled schedule(s)); Ctrl+C to stop")
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        return 130
    finally:
        scheduler.shutdown()
    return 0
