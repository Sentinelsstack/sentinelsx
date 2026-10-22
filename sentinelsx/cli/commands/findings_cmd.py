"""Findings CLI command (``sentinelsx findings``).

Views the canonical, cross-module findings persisted in the ``findings``
table (network scans persist automatically; ``webapp``, ``recon``,
``password`` and ``defensive`` opt in with ``--save``).
"""

from __future__ import annotations

import os

from ...core.findings import (
    CONFIDENCES,
    SEVERITIES,
    STATUSES,
    Finding,
    apply_triage,
    load_findings,
    summarize,
)
from .._console import console, error, print_json, print_table, section, success, warn


def add_parser(subparsers) -> None:
    """Register the ``findings`` subcommand."""
    parser = subparsers.add_parser(
        "findings",
        help="view persisted cross-module security findings",
        description=(
            "List and summarise canonical findings produced by every module "
            "(scans, webapp tests, defensive assessments, recon, password "
            "audits). Use --save on the producing commands, or scan (which "
            "persists by default), to populate them."
        ),
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="print a per-severity / per-module summary instead of the table",
    )
    parser.add_argument(
        "--severity",
        choices=SEVERITIES,
        help="only findings of this severity",
    )
    parser.add_argument("--module", help="only findings from this module")
    parser.add_argument("--target", help="only findings whose target starts with")
    parser.add_argument("--category", help="only findings of this category")
    parser.add_argument(
        "--status",
        choices=STATUSES,
        help="only findings in this workflow state",
    )
    parser.add_argument(
        "--confidence",
        choices=CONFIDENCES,
        help="only findings with this detector confidence",
    )
    parser.add_argument("--tag", help="only findings carrying this tag")
    parser.add_argument(
        "--run", type=int, metavar="ID", help="only findings from this run (see `sentinelsx runs`)"
    )
    parser.add_argument(
        "--assignee", help="only findings assigned to this operator (exact)"
    )
    parser.add_argument(
        "--limit", type=int, default=100, metavar="N", help="max rows (default 100)"
    )
    parser.add_argument("--json", action="store_true", help="print raw JSON output")
    parser.add_argument(
        "--export",
        metavar="PATH",
        help="write the selected findings to PATH instead of printing them",
    )
    parser.add_argument(
        "--format",
        choices=["jsonl", "csv", "sarif"],
        default="jsonl",
        help="export format (default: jsonl; csv is spreadsheet-ready, sarif is CI-ready)",
    )
    # -- triage (mutations) --------------------------------------------------
    triage = parser.add_argument_group("triage")
    triage.add_argument(
        "--id",
        action="append",
        metavar="UUID",
        help="target this finding for the triage actions (repeatable)",
    )
    triage.add_argument(
        "--all",
        action="store_true",
        help="apply the triage actions to every finding matching the filters",
    )
    triage.add_argument("--set-status", choices=STATUSES, metavar="STATUS")
    triage.add_argument(
        "--add-tag", action="append", default=[], metavar="TAG", help="repeatable"
    )
    triage.add_argument(
        "--remove-tag", action="append", default=[], metavar="TAG", help="repeatable"
    )
    triage.add_argument("--assign", metavar="OPERATOR")
    triage.add_argument(
        "--unassign", action="store_true", help="clear the assignee"
    )
    triage.add_argument(
        "--note",
        metavar="TEXT",
        help="operator justification appended to the triage audit event",
    )
    parser.set_defaults(func=run)


def _triage(args) -> int:
    """Apply a triage mutation and return the exit code."""
    ids = list(getattr(args, "id", None) or [])
    if not ids and not getattr(args, "all", False):
        error("triage actions need --id <uuid> (repeatable) or --all")
        return 2
    if not ids:
        # resolve the filter selection into explicit ids first (a mutation
        # must never silently cover more rows than the operator saw)
        try:
            selected = load_findings(
                module=args.module,
                severity=args.severity,
                target=args.target,
                category=args.category,
                assignee=getattr(args, "assignee", None),
                run_id=getattr(args, "run", None),
                limit=None,
            )
        except Exception as exc:  # noqa: BLE001
            error(f"could not query findings: {exc}")
            return 1
        if args.status:
            selected = [f for f in selected if f.status == args.status]
        if args.confidence:
            selected = [f for f in selected if f.confidence == args.confidence]
        if args.tag:
            selected = [f for f in selected if args.tag in (f.tags or [])]
        ids = [f.id for f in selected]
        if not ids:
            error("no findings match the filters")
            return 1
    try:
        updated, errors = apply_triage(
            ids,
            status=getattr(args, "set_status", None),
            add_tags=getattr(args, "add_tag", None) or [],
            remove_tags=getattr(args, "remove_tag", None) or [],
            assignee=getattr(args, "assign", None),
            clear_assignee=bool(getattr(args, "unassign", False)),
            actor=os.environ.get("USERNAME") or os.environ.get("USER") or "cli",
            note=getattr(args, "note", "") or "",
        )
    except ValueError as exc:
        error(str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001
        error(f"could not update findings: {exc}")
        return 1
    for message in errors:
        warn(message)
    if updated:
        success(f"triaged {updated} finding(s)")
        return 0
    error("no findings were updated")
    return 1


def run(args) -> int:
    """Execute the findings command. Returns exit code."""
    if any(
        (
            getattr(args, "set_status", None),
            getattr(args, "add_tag", None),
            getattr(args, "remove_tag", None),
            getattr(args, "assign", None),
            getattr(args, "unassign", False),
            getattr(args, "note", None),
        )
    ):
        if getattr(args, "export", None):
            error("--export applies to listing, not to triage actions")
            return 2
        return _triage(args)

    try:
        findings = load_findings(
            module=args.module,
            severity=args.severity,
            target=args.target,
            category=args.category,
            assignee=getattr(args, "assignee", None),
            run_id=getattr(args, "run", None),
            limit=max(0, int(args.limit)),
        )
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(f"could not query findings: {exc}")
        return 1

    # workflow filters are applied in memory (the table stores them as columns
    # but a status filter must not change the "newest first" ordering)
    status = getattr(args, "status", None)
    if status:
        findings = [f for f in findings if f.status == status]
    confidence = getattr(args, "confidence", None)
    if confidence:
        findings = [f for f in findings if f.confidence == confidence]
    tag = getattr(args, "tag", None)
    if tag:
        findings = [f for f in findings if tag in (f.tags or [])]

    export_path = getattr(args, "export", None)
    if export_path:
        from ...core.findings import export_findings

        fmt = getattr(args, "format", "jsonl")
        try:
            if fmt == "sarif":
                import json
                from pathlib import Path

                from ...core.sarif import build_sarif

                Path(export_path).write_text(
                    json.dumps(build_sarif(findings), indent=2), encoding="utf-8"
                )
                written = len(findings)
            else:
                written = export_findings(findings, export_path, fmt)
        except (OSError, ValueError) as exc:
            error(f"could not write {export_path}: {exc}")
            return 1
        success(f"exported {written} finding(s) to {export_path} ({fmt})")
        return 0

    if args.json:
        print_json([f.to_dict() for f in findings])
        return 0

    if args.summary:
        _print_summary(findings)
        return 0

    _print_table(findings)
    return 0


def _print_table(findings: list[Finding]) -> None:
    section("Persisted findings")
    if not findings:
        console.print(
            "[dim]No findings stored yet - run `sentinelsx scan` or "
            "`sentinelsx webapp --save` first.[/dim]"
        )
        return
    print_table(
        ["Severity", "CVSS", "Status", "Module", "Target", "Port", "Finding"],
        [
            (
                f.severity.upper(),
                f"{f.cvss:.1f}" if f.cvss is not None else "-",
                f.status or "-",
                f.module,
                f.target or "-",
                f.port if f.port is not None else "-",
                f.title,
            )
            for f in findings
        ],
        title=f"{len(findings)} finding(s)",
    )
    console.print("[dim]tip: --summary for counts, --json for scripting[/dim]")


def _print_summary(findings: list[Finding]) -> None:
    summary = summarize(findings)
    section("Findings summary")
    print_table(
        ["Severity", "Count"],
        [
            (name.upper(), count)
            for name, count in sorted(
                summary["by_severity"].items(),
                key=lambda kv: -_severity_order(kv[0]),
            )
            if count
        ],
        title=f"{summary['total']} finding(s) by severity",
    )
    by_module: dict[str, int] = {}
    for f in findings:
        by_module[f.module] = by_module.get(f.module, 0) + 1
    print_table(
        ["Module", "Count"],
        list(by_module.items()),
        title="by module",
    )


def _severity_order(name: str) -> int:
    """Rank helper for summary display (critical first)."""
    from ...core.findings import SEVERITY_RANK

    return SEVERITY_RANK.get(name, -1)


__all__ = ["add_parser", "run"]
