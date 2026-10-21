"""Findings-diff CLI command (``sentinelsx diff``).

Two modes:

* ``--target`` - compare the last two persisted scan runs for a target
  (network scans bind their findings to a run id; see
  :mod:`sentinelsx.core.diffing`); or
* ``--old/--new`` - compare two report JSON files at the normalised report
  level (hosts, ports, findings; see :mod:`sentinelsx.core.report_diff`).
"""

from __future__ import annotations

from ...core.diffing import diff_target
from ...core.report_diff import diff_reports
from .._console import console, error, print_json, print_table, section


def add_parser(subparsers) -> None:
    """Register the ``diff`` subcommand."""
    parser = subparsers.add_parser(
        "diff",
        help="diff the last two scans of a target (new/resolved findings)",
        description=(
            "Baseline diffing: compare the two most recent persisted scan "
            "runs of a target and list new and resolved findings by "
            "severity. Findings persist with every scan unless you pass "
            "--no-persist."
        ),
    )
    parser.add_argument("--target", required=False, help="exact scan target (run-diff mode)")
    parser.add_argument(
        "--old",
        metavar="PATH",
        help="report-diff mode: previous report JSON file",
    )
    parser.add_argument(
        "--new",
        metavar="PATH",
        help="report-diff mode: newer report JSON file",
    )
    parser.add_argument(
        "--fail-on",
        choices=["none", "info", "low", "medium", "high", "critical"],
        default="none",
        help=(
            "exit non-zero when a NEW finding reaches this severity "
            "(for gating pipelines; default: report only)"
        ),
    )
    parser.add_argument(
        "--include-triaged",
        action="store_true",
        help=(
            "gate on findings an operator already triaged away "
            "(false_positive/accepted/closed); by default they are suppressed"
        ),
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the diff command. Returns exit code."""
    if getattr(args, "old", None) or getattr(args, "new", None):
        return _run_report_diff(args)
    if not getattr(args, "target", None):
        error("diff needs --target (run-diff mode) or --old/--new (report-diff mode)")
        return 1
    try:
        result = diff_target(args.target)
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(f"could not diff: {exc}")
        return 1

    from ...core.findings import SEVERITY_RANK, normalise_severity, split_triaged

    included = result.added
    suppressed = 0
    if not getattr(args, "include_triaged", False):
        included, triaged = split_triaged(result.added)
        suppressed = len(triaged)

    if args.json:
        stats = result.stats()
        stats["gated_added"] = len(included)
        stats["suppressed_triaged"] = suppressed
        print_json(stats)
    else:
        section(f"Findings diff for {result.target}")
        if result.current_run is None:
            console.print(
                "[yellow]no persisted scan findings for this target[/yellow]"
            )
            console.print(
                "[dim]hint: run `sentinelsx scan --target ...` (without "
                "--no-persist) and try again after two runs[/dim]"
            )
            return 2
        baseline = (
            f"run #{result.baseline_run} against run #{result.current_run}"
            if result.baseline_run is not None
            else f"first persisted run: #{result.current_run} (empty baseline)"
        )
        console.print(f"[dim]{baseline}[/dim]")
        _print_added(result.added)
        _print_resolved(result.resolved)
        console.print(f"[dim]unchanged: {result.unchanged}[/dim]")
        if suppressed:
            console.print(
                f"[dim]suppressed: {suppressed} added finding(s) already "
                "triaged away (--include-triaged to gate on them)[/dim]"
            )

    # -- gating -----------------------------------------------------------
    if args.fail_on == "none":
        return 0

    threshold = SEVERITY_RANK[normalise_severity(args.fail_on)]
    worst = max((f.rank() for f in included), default=-1)
    if worst >= threshold:
        console.print(
            f"[red]fail: new findings at or above {args.fail_on!r} "
            f"({len(included)} added)[/red]"
        )
        return 2
    if not args.json:
        console.print(f"  [green]ok[/green] no new findings at or above {args.fail_on!r}")
    return 0


def _print_added(added: list) -> None:
    console.print(f"[bold cyan]Added ({len(added)}):[/bold cyan]")
    if not added:
        console.print("  [dim]none[/dim]")
        return
    print_table(
        ["Severity", "Target", "Port", "Finding"],
        [
            (f.severity.upper(), f.target or "-", f.port if f.port is not None else "-", f.title)
            for f in sorted(added, key=lambda x: -x.rank())
        ],
    )


def _print_resolved(resolved: list) -> None:
    console.print(f"[bold green]Resolved ({len(resolved)}):[/bold green]")
    if not resolved:
        console.print("  [dim]none[/dim]")
        return
    for f in sorted(resolved, key=lambda x: -x.rank()):
        console.print(f"  [green]-[/green] [{f.severity}] {f.title}")


# -- report-diff mode (--old/--new) ---------------------------------------------


def _run_report_diff(args) -> int:
    """Compare two report JSON files via :mod:`sentinelsx.core.report_diff`."""
    import json
    from pathlib import Path

    old_path, new_path = args.old, args.new
    if not (old_path and new_path):
        error("report-diff mode needs both --old and --new")
        return 1
    try:
        with Path(old_path).open("r", encoding="utf-8") as fh:
            old_data = json.load(fh)
        with Path(new_path).open("r", encoding="utf-8") as fh:
            new_data = json.load(fh)
        diff = diff_reports(old_data, new_data)
    except Exception as exc:  # noqa: BLE001 - surface file/parse errors
        error(f"could not diff reports: {exc}")
        return 1

    if args.json:
        payload = diff.stats()
        payload["gate"] = _gate_report_diff(diff, args.fail_on, quiet=True)
        print_json(payload)
        return payload["gate"]["code"]

    section(f"Report diff: {old_path} -> {new_path}")
    console.print(f"[dim]targets: {old_path} vs {new_path}[/dim]")
    _print_simple("Added hosts", diff.added_hosts)
    _print_simple("Removed hosts", diff.removed_hosts)
    print_table(
        ["Change", "Host", "Port"],
        [
            ("[red]closed[/red]", host, port)
            for host, port in diff.closed_ports
        ]
        + [
            ("[green]opened[/green]", host, port)
            for host, port in diff.opened_ports
        ],
    )
    if diff.added_findings or diff.resolved_findings or diff.changed_findings:
        print_table(
            ["Change", "Severity", "Finding", "Host"],
            [
                ("[red]NEW[/red]", f.get("severity", "?"), f.get("title") or f.get("name"), f.get("host") or "-")
                for f in diff.added_findings
            ]
            + [
                ("[green]RESOLVED[/green]", f.get("severity", "?"), f.get("title") or f.get("name"), f.get("host") or "-")
                for f in diff.resolved_findings
            ]
            + [
                (
                    "CHANGED",
                    f["new_severity"],
                    f["finding"],
                    f"{f['old_severity']} -> {f['new_severity']}",
                )
                for f in diff.changed_findings
            ],
        )
    if diff.severity_delta:
        console.print(
            "[bold cyan]Severity deltas:[/bold cyan] "
            + ", ".join(f"{sev}: {delta:+d}" for sev, delta in sorted(diff.severity_delta.items()))
        )
    if diff.total_changes() == 0:
        console.print("  [green]no differences detected[/green]")
    return _gate_report_diff(diff, args.fail_on).get("code", 0)


def _gate_report_diff(diff, fail_on: str, quiet: bool = False) -> dict:
    """Gate a report-diff on new (or escalated) findings; returns a summary.

    Report files do not carry triage state, so unlike the run-diff mode there
    is nothing to suppress here: a finding that appears in the new report is
    new for this comparison.
    """
    from ...core.findings import SEVERITY_RANK, normalise_severity

    summary: dict = {
        "fail_on": fail_on,
        "added": len(diff.added_findings),
        "escalated": len(diff.changed_findings),
        "breached": False,
        "code": 0,
    }
    if fail_on == "none":
        return summary
    threshold = SEVERITY_RANK[normalise_severity(fail_on)]
    breaches = [
        f.get("severity", "info") for f in diff.added_findings
    ] + [f.get("new_severity", "info") for f in diff.changed_findings]
    breached = [
        severity
        for severity in breaches
        if SEVERITY_RANK.get(normalise_severity(severity), 0) >= threshold
    ]
    summary["breached"] = bool(breached)
    summary["code"] = 2 if breached else 0
    if breached and not quiet:
        console.print(
            f"[red]fail: {len(breached)} new or escalated finding(s) at or "
            f"above {fail_on!r}[/red]"
        )
    elif not breached and not quiet:
        console.print(
            f"  [green]ok[/green] no new or escalated findings at or above {fail_on!r}"
        )
    return summary


def _print_simple(title: str, values: list) -> None:
    console.print(f"[bold cyan]{title} ({len(values)}):[/bold cyan]")
    if values:
        for v in values:
            console.print(f"  - {v}")
    else:
        console.print("  [dim]none[/dim]")


__all__ = ["add_parser", "run"]
