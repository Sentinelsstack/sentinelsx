"""Runs CLI command (``sentinelsx runs``).

Lists the generic run ledger (schema v7): every module that persists findings
records one row, including clean runs with zero findings.  Use
``sentinelsx findings --run <id>`` to inspect the findings produced by a run.
"""

from __future__ import annotations

from ...core.runs import RUN_STATUSES, count_runs, list_runs
from .._console import console, error, print_json, print_table, section


def _short_ts(value: str | None) -> str:
    if not value:
        return "-"
    return value[:19].replace("T", " ")


def _short_bytes(value: int) -> str:
    size = float(max(0, int(value)))
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{int(value)} B"


def add_parser(subparsers) -> None:
    """Register the ``runs`` subcommand."""
    parser = subparsers.add_parser(
        "runs",
        help="list persisted module runs (scan/assessment history)",
        description=(
            "List the generic run ledger: every module that persisted findings "
            "(scan, webapp, recon, password, defensive) records its target, "
            "status and timestamps. Clean runs are listed too."
        ),
    )
    parser.add_argument("--module", help="only runs from this module")
    parser.add_argument("--target", help="only runs whose target starts with")
    parser.add_argument("--status", choices=RUN_STATUSES, help="only this run status")
    parser.add_argument(
        "--limit", type=int, default=50, metavar="N", help="max rows (default 50)"
    )
    parser.add_argument(
        "--offset", type=int, default=0, metavar="N", help="skip the newest N rows"
    )
    parser.add_argument("--json", action="store_true", help="print raw JSON output")
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the runs command. Returns exit code."""
    module = getattr(args, "module", None)
    target = getattr(args, "target", None)
    status = getattr(args, "status", None)
    try:
        runs = list_runs(
            module=module,
            target=target,
            status=status,
            limit=max(0, int(args.limit)),
            offset=max(0, int(args.offset)),
        )
        total = count_runs(module=module, target=target, status=status)
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(f"could not query runs: {exc}")
        return 1

    if args.json:
        print_json({"count": len(runs), "total": total, "runs": runs})
        return 0

    section("Run history")
    if not runs:
        console.print(
            "[dim]No runs recorded yet - `sentinelsx scan` records one "
            "automatically; other modules record when run with --save.[/dim]"
        )
        return 0
    print_table(
        ["ID", "Module", "Target", "Status", "Started", "Findings", "Raw"],
        [
            (
                row["id"],
                row["module"],
                row["target"] or "-",
                row["status"],
                _short_ts(row["started_at"]),
                row["finding_count"],
                _short_bytes(row.get("raw_bytes", 0)) if row.get("raw_bytes") else "-",
            )
            for row in runs
        ],
        title=f"{len(runs)} of {total} run(s)",
    )
    console.print(
        "[dim]tip: `sentinelsx findings --run <id>` shows a run's findings; "
        "`admin storage` reports archive usage[/dim]"
    )
    return 0
