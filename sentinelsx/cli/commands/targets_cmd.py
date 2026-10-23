"""Target inventory CLI command (``sentinelsx targets``).

Network scans create target rows implicitly; this command turns the table into
a small asset inventory that can be curated explicitly.  Rows carry tags,
criticality, a lifecycle status and an owner, and every listing includes the
rollup of findings/runs/schedules for that host.

Deleting a target only detaches its runs - findings and run history are never
deleted by this command.
"""

from __future__ import annotations

import os

from ...core.coverage import (
    inventory_summary,
    portfolio_drift,
    stale_targets,
    target_changes,
    target_trend,
)
from ...core.findings import SEVERITIES
from ...core.targets import (
    TARGET_STATUSES,
    add_target,
    count_targets,
    delete_target,
    export_targets,
    find_target,
    get_target,
    import_targets,
    list_targets,
    update_target,
)
from .._console import console, error, print_json, print_table, section, success

_FIELDS_HELP = (
    "name, ip, description, tags, criticality, status and owner; host is "
    "immutable because findings and runs are keyed by it"
)


def _actor() -> str:
    return os.environ.get("USERNAME") or os.environ.get("USER") or "cli"


def add_parser(subparsers) -> None:
    """Register the ``targets`` subcommand."""
    parser = subparsers.add_parser(
        "targets",
        help="manage the persisted target/asset inventory",
        description=(
            "List, curate and export the target inventory. Network scans create "
            "rows automatically; add/update/import enrich them with tags, "
            "criticality, lifecycle status and an owner. Deleting a target "
            "never deletes findings."
        ),
    )
    action = parser.add_subparsers(dest="action", required=True, metavar="ACTION")

    listing = action.add_parser("list", help="list inventory rows with rollups")
    listing.add_argument("--status", choices=TARGET_STATUSES, help="lifecycle status")
    listing.add_argument(
        "--criticality", choices=SEVERITIES, help="business criticality"
    )
    listing.add_argument("--tag", help="only rows carrying this tag")
    listing.add_argument(
        "--search", metavar="TEXT", help="match host, name, owner, description or tag"
    )
    listing.add_argument(
        "--limit", type=int, default=200, metavar="N", help="max rows (default 200)"
    )
    listing.add_argument(
        "--offset", type=int, default=0, metavar="N", help="skip N rows"
    )
    listing.add_argument("--json", action="store_true")
    listing.set_defaults(func=run, targets_action="list")

    summary = action.add_parser(
        "summary", help="coverage, open findings and the riskiest assets"
    )
    summary.add_argument("--json", action="store_true")
    summary.set_defaults(func=run, targets_action="summary")

    stale = action.add_parser(
        "stale", help="assets whose last run is older than --days (or never)"
    )
    stale.add_argument(
        "--days",
        type=int,
        default=30,
        metavar="N",
        help="consider coverage stale after N days (default 30)",
    )
    stale.add_argument(
        "--include-retired",
        action="store_true",
        help="also list retired assets (never-scanned assets are always listed)",
    )
    stale.add_argument("--json", action="store_true")
    stale.set_defaults(func=run, targets_action="stale")

    trend = action.add_parser(
        "trend", help="per-run finding trend for one asset"
    )
    trend.add_argument("--id", type=int, required=True, dest="target_id")
    trend.add_argument(
        "--limit",
        type=int,
        default=20,
        metavar="N",
        help="how many recent runs to consider (default 20, max 200)",
    )
    trend.add_argument("--json", action="store_true")
    trend.set_defaults(func=run, targets_action="trend")

    changes = action.add_parser(
        "changes", help="named new/resolved findings since the previous run"
    )
    changes.add_argument("--id", type=int, required=True, dest="target_id")
    changes.add_argument(
        "--limit",
        type=int,
        default=100,
        metavar="N",
        help="cap each list at N findings (default 100, max 500)",
    )
    changes.add_argument("--json", action="store_true")
    changes.set_defaults(func=run, targets_action="changes")

    drift = action.add_parser(
        "drift", help="assets whose latest runs introduced or resolved findings"
    )
    drift.add_argument(
        "--include-retired",
        action="store_true",
        help="include retired assets",
    )
    drift.add_argument(
        "--include-unchanged",
        action="store_true",
        help="also list scanned assets with no changes",
    )
    drift.add_argument(
        "--limit",
        type=int,
        default=100,
        metavar="N",
        help="cap the table at N assets (default 100, max 500)",
    )
    drift.add_argument("--json", action="store_true")
    drift.set_defaults(func=run, targets_action="drift")

    show = action.add_parser("show", help="show one inventory row")
    selector = show.add_mutually_exclusive_group(required=True)
    selector.add_argument("--id", type=int, dest="target_id", help="row id")
    selector.add_argument("--host", help="host or URL")
    show.add_argument("--json", action="store_true")
    show.set_defaults(func=run, targets_action="show")

    add = action.add_parser("add", help="add a host to the inventory")
    add.add_argument("host", help="IP, hostname or URL (stored as the bare host)")
    _field_args(add)
    add.add_argument("--json", action="store_true")
    add.set_defaults(func=run, targets_action="add")

    update = action.add_parser("update", help="update inventory metadata")
    update.add_argument("--id", type=int, required=True, dest="target_id")
    _field_args(update, updating=True)
    update.add_argument("--json", action="store_true")
    update.set_defaults(func=run, targets_action="update")

    remove = action.add_parser("remove", help="delete a target (runs are detached)")
    remove.add_argument("--id", type=int, required=True, dest="target_id")
    remove.add_argument("--json", action="store_true")
    remove.set_defaults(func=run, targets_action="remove")

    importer = action.add_parser("import", help="upsert rows from CSV or JSON")
    importer.add_argument("path", help="file to import (.csv or .json)")
    importer.add_argument(
        "--format", choices=["auto", "csv", "json"], default="auto"
    )
    importer.add_argument("--json", action="store_true")
    importer.set_defaults(func=run, targets_action="import")

    exporter = action.add_parser("export", help="write the inventory to CSV or JSON")
    exporter.add_argument("path", help="destination file (.csv or .json)")
    exporter.add_argument(
        "--format", choices=["auto", "csv", "json"], default="auto"
    )
    exporter.add_argument("--json", action="store_true")
    exporter.set_defaults(func=run, targets_action="export")


def _field_args(parser, *, updating: bool = False) -> None:
    parser.add_argument("--name", help="friendly name (default: the host)")
    parser.add_argument("--ip", help="resolved IPv4/IPv6 address")
    parser.add_argument("--description", help="free-form note")
    parser.add_argument(
        "--tag",
        action="append",
        default=None,
        dest="tags",
        metavar="TAG",
        help="label the target (repeatable; replaces the tag list on update)",
    )
    parser.add_argument(
        "--criticality", choices=SEVERITIES, help="business criticality"
    )
    parser.add_argument(
        "--status", choices=TARGET_STATUSES, help="lifecycle status"
    )
    parser.add_argument("--owner", help="operator responsible for the asset")
    if updating:
        parser.add_argument(
            "--clear-tags", action="store_true", help="remove every tag"
        )
        parser.add_argument(
            "--clear-owner", action="store_true", help="remove the owner"
        )


def run(args) -> int:
    """Dispatch the targets action and return an exit code."""
    action = str(getattr(args, "targets_action", None) or "")
    handlers = {
        "list": _list,
        "summary": _summary,
        "stale": _stale,
        "trend": _trend,
        "changes": _changes,
        "drift": _drift,
        "show": _show,
        "add": _add,
        "update": _update,
        "remove": _remove,
        "import": _import,
        "export": _export,
    }
    handler = handlers.get(action)
    if handler is None:
        error("unknown targets action")
        return 2
    return handler(args)


def _list(args) -> int:
    filters = {
        "status": args.status,
        "criticality": args.criticality,
        "tag": args.tag,
        "search": args.search,
    }
    try:
        rows = list_targets(
            **filters,
            limit=max(0, int(args.limit)),
            offset=max(0, int(args.offset)),
        )
        total = count_targets(**filters)
    except ValueError as exc:
        error(str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(f"could not query targets: {exc}")
        return 1

    if args.json:
        print_json({"count": len(rows), "total": total, "targets": rows})
        return 0

    section("Target inventory")
    if not rows:
        console.print(
            "[dim]no targets yet - `sentinelsx scan` records them, or add one "
            "with `sentinelsx targets add 10.0.0.5`[/dim]"
        )
        return 0
    print_table(
        ["ID", "Host", "Criticality", "Status", "Owner", "Tags", "Open", "Runs"],
        [
            (
                row["id"],
                row["host"],
                (row["criticality"] or "-").upper(),
                row["status"],
                row["owner"] or "-",
                ",".join(row["tags"]) or "-",
                row["stats"]["findings"]["open"],
                row["stats"]["runs"]["total"],
            )
            for row in rows
        ],
        title=f"{len(rows)} of {total} target(s)",
    )
    console.print(
        "[dim]tip: `targets show --host HOST` prints the full rollup; "
        "`targets export assets.csv` shares the inventory[/dim]"
    )
    return 0


def _summary(args) -> int:
    try:
        data = inventory_summary()
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(f"could not build the inventory summary: {exc}")
        return 1

    if args.json:
        print_json(data)
        return 0

    targets = data["targets"]
    coverage = data["coverage"]
    findings = data["findings"]

    section("Asset inventory summary")
    if not targets["total"]:
        console.print(
            "[dim]no targets yet - `sentinelsx scan` records them implicitly, "
            "or add one with `sentinelsx targets add 10.0.0.5`[/dim]"
        )
        return 0
    print_table(
        ["Coverage", "Value"],
        [
            ("targets", targets["total"]),
            ("scanned at least once", coverage["scanned"]),
            ("never scanned", coverage["never_scanned"]),
            ("  of which active", coverage["never_scanned_active"]),
            ("coverage", f"{coverage['percent_scanned']}%"),
            ("needs a rescan", coverage["needs_scan"]),
            ("targets with open findings", findings["targets_with_open"]),
        ],
        title="coverage",
    )
    print_table(
        ["Freshness", "Targets"],
        [
            ("fresh (<= 7d)", coverage["freshness"]["fresh"]),
            ("aging (<= 30d)", coverage["freshness"]["aging"]),
            ("stale (> 30d)", coverage["freshness"]["stale"]),
            ("never scanned", coverage["freshness"]["never"]),
        ],
        title="coverage freshness",
    )
    print_table(
        ["Status", "Targets"],
        [
            (status, count)
            for status, count in targets["by_status"].items()
        ],
        title="by lifecycle status",
    )
    print_table(
        ["Criticality", "Targets"],
        [
            (severity.upper(), count)
            for severity, count in targets["by_criticality"].items()
        ],
        title="by business criticality",
    )
    print_table(
        ["Severity", "Total", "Open"],
        [
            (
                severity.upper(),
                findings["by_severity"][severity],
                findings["open_by_severity"][severity],
            )
            for severity in SEVERITIES
        ],
        title=f"findings: {findings['total']} total, {findings['open']} open",
    )

    if data["top_targets"]:
        print_table(
            ["ID", "Host", "Criticality", "Open", "Risk"],
            [
                (
                    row["id"],
                    row["host"],
                    (row["criticality"] or "-").upper(),
                    row["open"],
                    row["risk_score"],
                )
                for row in data["top_targets"]
            ],
            title="riskiest assets",
        )
    if findings["unknown_targets"]:
        console.print(
            f"[yellow]warning:[/yellow] {findings['unknown_targets']} finding "
            "host(s) are not in the inventory "
            "(see `targets summary --json` for the list)"
        )
    return 0


def _stale(args) -> int:
    try:
        rows = stale_targets(
            days=int(args.days),
            include_retired=bool(args.include_retired),
        )
    except ValueError as exc:
        error(str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(f"could not query stale targets: {exc}")
        return 1

    if args.json:
        print_json(
            {"days": int(args.days), "count": len(rows), "targets": rows}
        )
        return 0

    section("Scan-due assets")
    if not rows:
        console.print(
            f"[dim]every scannable asset has a run newer than "
            f"{int(args.days)} day(s)[/dim]"
        )
        return 0
    print_table(
        ["ID", "Host", "Criticality", "Last run", "Age", "Risk"],
        [
            (
                row["id"],
                row["host"],
                (row["criticality"] or "-").upper(),
                (row["stats"]["runs"]["last_run_at"] or "-")[:10],
                "never"
                if row["days_since_run"] is None
                else f"{row['days_since_run']}d",
                row["risk_score"],
            )
            for row in rows
        ],
        title=f"{len(rows)} asset(s) due for a scan",
    )
    return 0


def _trend(args) -> int:
    try:
        data = target_trend(int(args.target_id), limit=int(args.limit))
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(f"could not build the trend: {exc}")
        return 1
    if data is None:
        error("no such target in the inventory")
        return 1

    if args.json:
        print_json(data)
        return 0

    row = data["target"]
    summary = data["summary"]
    section(f"Finding trend - {row['host']}")
    if not data["runs"]:
        console.print("[dim]no runs recorded for this exact host[/dim]")
        return 0
    print_table(
        ["Run", "Started", "Status", "Findings", "New", "Resolved"],
        [
            (
                entry["run_id"],
                (entry["started_at"] or "")[:19].replace("T", " "),
                entry["status"],
                entry["findings"],
                f"+{entry['new_findings']}",
                f"-{entry['resolved_findings']}",
            )
            for entry in data["runs"]
        ],
        title=f"{summary['run_count']} run(s), oldest first",
    )
    change = summary["change"]
    sign = "+" if change > 0 else ""
    days = summary["days_since_run"]
    age = "never run" if days is None else f"{days} day(s) ago"
    if summary["run_count"] < 2:
        comparison = "baseline (no previous run)"
    else:
        comparison = f"{sign}{change} vs previous"
    console.print(
        f"[bold]{summary['trend']}[/bold] · latest "
        f"{summary['latest_findings']} finding(s) ({comparison}) "
        f"· new {summary['new_findings']}, resolved "
        f"{summary['resolved_findings']} · last run {age}"
    )
    return 0


def _changes(args) -> int:
    try:
        data = target_changes(int(args.target_id), limit=int(args.limit))
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(f"could not compare runs: {exc}")
        return 1
    if data is None:
        error("no such target in the inventory")
        return 1

    if args.json:
        print_json(data)
        return 0

    row = data["target"]
    summary = data["summary"]
    section(f"Changes since previous run - {row['host']}")
    if data["to_run"] is None:
        console.print("[dim]no runs recorded for this exact host[/dim]")
        return 0

    if summary["baseline"]:
        console.print(
            f"[dim]baseline: no previous run, so the {summary['new']} "
            f"finding(s) from run #{data['to_run']['id']} are all new[/dim]"
        )
    else:
        console.print(
            f"run #{data['from_run']['id']} -> run #{data['to_run']['id']} "
            f"· new {summary['new']} · resolved {summary['resolved']} "
            f"· unchanged {summary['unchanged']}"
        )

    for label, items, total in (
        ("New", data["new"], summary["new"]),
        ("Resolved", data["resolved"], summary["resolved"]),
    ):
        if not items:
            continue
        print_table(
            ["Severity", "Title", "Port"],
            [
                (
                    str(item["severity"]).upper(),
                    item["title"],
                    item["port"] if item["port"] is not None else "-",
                )
                for item in items
            ],
            title=f"{label} findings ({total})",
        )
    if not summary["new"] and not summary["resolved"]:
        console.print("[dim]no finding changes between the two latest runs[/dim]")
    if summary["truncated"]:
        console.print(
            f"[dim]lists capped at {max(1, min(int(args.limit), 500))} "
            "entry/entries; --json keeps the full totals[/dim]"
        )
    return 0


def _drift(args) -> int:
    try:
        data = portfolio_drift(
            include_retired=bool(args.include_retired),
            include_unchanged=bool(args.include_unchanged),
            limit=int(args.limit),
        )
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(f"could not build the drift overview: {exc}")
        return 1

    if args.json:
        print_json(data)
        return 0

    summary = data["summary"]
    section("Portfolio drift")
    if not data["targets"]:
        console.print("[dim]no asset changed between its two latest runs[/dim]")
        return 0
    print_table(
        ["Host", "Criticality", "New", "Resolved", "Net", "New C/H"],
        [
            (
                row["host"],
                (row["criticality"] or "-").upper(),
                row["new"],
                row["resolved"],
                f"{row['net']:+d}",
                f"{row['new_by_severity']['critical']}/"
                f"{row['new_by_severity']['high']}",
            )
            for row in data["targets"]
        ],
        title=(
            f"{len(data['targets'])} asset(s) compared"
            if args.include_unchanged
            else f"{len(data['targets'])} asset(s) with changes"
        ),
    )
    baseline = summary["baseline_assets"]
    console.print(
        f"[bold]{summary['assets_changed']}[/bold] of "
        f"{summary['assets_with_runs']} scanned asset(s) changed "
        f"· new {summary['new']}, resolved {summary['resolved']}"
        + (f" · {baseline} baseline" if baseline else "")
    )
    if summary["truncated"]:
        console.print(
            f"[dim]table capped at {max(1, min(int(args.limit), 500))} "
            "asset(s); --json keeps the whole-portfolio totals[/dim]"
        )
    return 0


def _show(args) -> int:
    try:
        row = (
            get_target(int(args.target_id))
            if getattr(args, "target_id", None) is not None
            else find_target(str(args.host))
        )
    except ValueError as exc:
        error(str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001
        error(f"could not query targets: {exc}")
        return 1
    if row is None:
        error("no such target in the inventory")
        return 1
    if args.json:
        print_json(row)
        return 0

    section(f"Target #{row['id']} - {row['host']}")
    print_table(
        ["Field", "Value"],
        [
            ("name", row["name"] or "-"),
            ("ip", row["ip"] or "-"),
            ("criticality", row["criticality"]),
            ("status", row["status"]),
            ("owner", row["owner"] or "-"),
            ("tags", ",".join(row["tags"]) or "-"),
            ("description", row["description"] or "-"),
            ("created", (row["created_at"] or "")[:19].replace("T", " ")),
            ("updated", (row["updated_at"] or "")[:19].replace("T", " ")),
        ],
    )
    stats = row["stats"]
    print_table(
        ["Rollup", "Value"],
        [
            ("findings", stats["findings"]["total"]),
            ("open findings", stats["findings"]["open"]),
            *[
                (f"  {severity}", count)
                for severity, count in stats["findings"]["by_severity"].items()
            ],
            ("runs", stats["runs"]["total"]),
            ("last run", (stats["runs"]["last_run_at"] or "-")[:19]),
            ("last status", stats["runs"]["last_status"] or "-"),
            ("schedules", stats["schedules"]),
        ],
        title="findings, runs and schedules",
    )
    return 0


def _add(args) -> int:
    try:
        row = add_target(
            args.host,
            name=args.name,
            ip=args.ip,
            description=args.description or "",
            tags=args.tags,
            criticality=args.criticality or "info",
            status=args.status or "active",
            owner=args.owner,
            actor=_actor(),
        )
    except ValueError as exc:
        error(str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001
        error(f"could not add target: {exc}")
        return 1
    if args.json:
        print_json(row)
        return 0
    success(f"added target #{row['id']} ({row['host']})")
    return 0


def _update(args) -> int:
    changes: dict[str, object] = {}
    for field in ("name", "ip", "description", "criticality", "status", "owner"):
        value = getattr(args, field, None)
        if value is not None:
            changes[field] = value
    if args.tags:
        changes["tags"] = list(args.tags)
    elif getattr(args, "clear_tags", False):
        changes["tags"] = []
    if getattr(args, "clear_owner", False):
        changes["owner"] = None
    if not changes:
        error(f"nothing to update; pass at least one of: {_FIELDS_HELP}")
        return 2
    try:
        row = update_target(int(args.target_id), actor=_actor(), **changes)
    except LookupError as exc:
        error(str(exc))
        return 1
    except ValueError as exc:
        error(str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001
        error(f"could not update target: {exc}")
        return 1
    if args.json:
        print_json(row)
        return 0
    success(f"updated target #{row['id']} ({', '.join(sorted(changes))})")
    return 0


def _remove(args) -> int:
    try:
        deleted = delete_target(int(args.target_id), actor=_actor())
    except Exception as exc:  # noqa: BLE001
        error(f"could not delete target: {exc}")
        return 1
    if not deleted:
        error(f"no target with id {args.target_id}")
        return 1
    if args.json:
        print_json({"id": int(args.target_id), "deleted": True, "runs": "detached"})
        return 0
    success(
        f"deleted target #{args.target_id}; its runs were detached and every "
        "finding was kept"
    )
    return 0


def _import(args) -> int:
    try:
        result = import_targets(args.path, fmt=args.format, actor=_actor())
    except (OSError, ValueError) as exc:
        error(str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001
        error(f"could not import targets: {exc}")
        return 1
    if args.json:
        print_json(result)
        return 0
    success(
        f"imported {result['imported']} new and updated {result['updated']} "
        f"target(s); skipped {result['skipped']}"
    )
    for message in result["errors"]:
        console.print(f"[yellow]warning:[/yellow] {message}")
    return 0


def _export(args) -> int:
    try:
        result = export_targets(args.path, fmt=args.format, actor=_actor())
    except (OSError, ValueError) as exc:
        error(str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001
        error(f"could not export targets: {exc}")
        return 1
    if args.json:
        print_json(result)
        return 0
    success(
        f"exported {result['count']} target(s) to {result['path']} "
        f"({result['format']})"
    )
    return 0


__all__ = ["add_parser", "run"]
