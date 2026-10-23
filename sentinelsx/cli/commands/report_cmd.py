"""Reporting CLI command (``sentinelsx report``)."""

from __future__ import annotations

import json
from pathlib import Path

from ...modules.reporting import Reporter
from .._console import console, error, success


def add_parser(subparsers) -> None:
    """Register the ``report`` subcommand."""
    parser = subparsers.add_parser(
        "report", help="generate a report from scan/assessment data"
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--input", metavar="PATH", help="input JSON data file"
    )
    source.add_argument(
        "--from-db",
        action="store_true",
        help=(
            "render the persisted findings (honours the filters below); "
            "dismissed findings are excluded unless --include-triaged"
        ),
    )
    parser.add_argument(
        "--format",
        required=True,
        choices=["json", "html", "pdf"],
        help="report format",
    )
    parser.add_argument(
        "--output", required=True, metavar="PATH", help="output file path"
    )
    # -- filters (--from-db only) -------------------------------------------
    parser.add_argument("--target", help="only findings whose target starts with")
    parser.add_argument("--module", help="only findings from this module")
    parser.add_argument("--severity", help="only findings of this severity")
    parser.add_argument("--status", help="only findings in this workflow state")
    parser.add_argument("--tag", help="only findings carrying this tag")
    parser.add_argument(
        "--limit", type=int, default=None, metavar="N", help="cap the rows included"
    )
    parser.add_argument(
        "--include-triaged",
        action="store_true",
        help="also include false_positive/accepted/closed findings",
    )
    parser.add_argument("--title", help="report title (--from-db only)")
    parser.add_argument(
        "--inventory",
        action="store_true",
        help=(
            "add an asset-inventory coverage section (--from-db only); the "
            "summary covers every persisted finding, not just the filtered rows"
        ),
    )
    parser.set_defaults(func=run)


def _db_payload(args) -> tuple[dict, int]:
    """Build a report payload from persisted findings; returns (data, excluded)."""
    from ...core.findings import load_findings, split_triaged

    limit = args.limit if args.limit is None else max(0, int(args.limit))
    findings = load_findings(
        module=args.module,
        severity=args.severity,
        target=args.target,
        limit=limit,
    )
    if args.status:
        findings = [f for f in findings if f.status == args.status]
    if args.tag:
        findings = [f for f in findings if args.tag in (f.tags or [])]

    excluded = 0
    if not args.include_triaged:
        findings, triaged = split_triaged(findings)
        excluded = len(triaged)

    filters = {
        key: value
        for key, value in (
            ("target", args.target),
            ("module", args.module),
            ("severity", args.severity),
            ("status", args.status),
            ("tag", args.tag),
            ("limit", args.limit),
        )
        if value is not None
    }
    payload = {
        "target": args.target or "",
        "findings": [f.to_dict() for f in findings],
        "meta": {
            "title": args.title or "SentinelsX Security Assessment Report",
            "source": "findings-db",
            "filters": filters,
            "excluded_triaged": excluded,
        },
    }
    if getattr(args, "inventory", False):
        from ...core.coverage import inventory_summary

        payload["inventory"] = inventory_summary()
    return payload, excluded


def run(args) -> int:
    """Execute the report command. Returns exit code."""
    filters_used = any(
        getattr(args, name, None) is not None
        for name in ("target", "module", "severity", "status", "tag", "limit", "title")
    ) or bool(getattr(args, "inventory", False))
    if not getattr(args, "from_db", False) and (
        filters_used or getattr(args, "include_triaged", False)
    ):
        error(
            "--target/--module/--severity/--status/--tag/--limit/--title/"
            "--inventory only apply to --from-db"
        )
        return 2

    if getattr(args, "from_db", False):
        try:
            data, excluded = _db_payload(args)
        except Exception as exc:  # noqa: BLE001 - surface DB errors
            error(f"could not query findings: {exc}")
            return 1
        if excluded:
            console.print(
                f"[dim]{excluded} dismissed finding(s) excluded "
                "(use --include-triaged to include them)[/dim]"
            )
        if not data["findings"]:
            console.print("[yellow]warning: no findings match the selection[/yellow]")
        source_label = "persisted findings"
    else:
        try:
            data = _load_json(args.input)
        except Exception as exc:  # noqa: BLE001 - surface file/parse errors
            error(f"could not read input: {exc}")
            return 1
        source_label = args.input

    output = args.output
    try:
        console.print(
            f"[bold cyan]Generating {args.format.upper()} report[/bold cyan] "
            f"from {source_label}"
        )
        path = Reporter().generate(args.format, data, output)
    except Exception as exc:  # noqa: BLE001 - surface generator errors
        error(str(exc))
        return 1
    success(f"{args.format.upper()} report written to {path}")
    return 0


def _load_json(path: str):
    with Path(path).open("r", encoding="utf-8") as fh:
        return json.load(fh)
