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
    parser.add_argument(
        "--input", required=True, metavar="PATH", help="input JSON data file"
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
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the report command. Returns exit code."""
    try:
        data = _load_json(args.input)
    except Exception as exc:  # noqa: BLE001 - surface file/parse errors
        error(f"could not read input: {exc}")
        return 1

    output = args.output
    try:
        console.print(
            f"[bold cyan]Generating {args.format.upper()} report[/bold cyan] "
            f"from {args.input}"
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
