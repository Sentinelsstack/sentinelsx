"""Topology graph CLI command (``sentinelsx topology``)."""

from __future__ import annotations

import json
from pathlib import Path

from ...modules.reporting.topology import build_topology, to_dot, to_mermaid
from .._console import console, error, print_json, success


def add_parser(subparsers) -> None:
    """Register the ``topology`` subcommand."""
    parser = subparsers.add_parser(
        "topology",
        help="render an attack-surface topology graph (mermaid/DOT)",
        description=(
            "Build a topology graph from engagement data (scan hosts/ports, "
            "traceroute hops, recon inventory, findings) and output it as "
            "mermaid or graphviz DOT. The HTML report embeds the graph "
            "automatically when the input contains scan/recon data."
        ),
    )
    parser.add_argument("--input", required=True, metavar="PATH", help="input JSON data file")
    parser.add_argument(
        "--format",
        choices=["mermaid", "dot", "json"],
        default="mermaid",
        help="output format (default: mermaid)",
    )
    parser.add_argument(
        "--output",
        metavar="PATH",
        help="write the graph to a file instead of stdout",
    )
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the topology command. Returns exit code."""
    try:
        with Path(args.input).open("r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:  # noqa: BLE001 - surface file/parse errors
        error(f"could not read input: {exc}")
        return 1

    try:
        graph = build_topology(data)
    except Exception as exc:  # noqa: BLE001
        error(f"could not build topology: {exc}")
        return 1

    if args.format == "json":
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(json.dumps(graph, indent=2) + "\n", encoding="utf-8")
            success(f"topology graph written to {out_path}")
        else:
            print_json(graph)
        return 0

    rendered = to_mermaid(graph) if args.format == "mermaid" else to_dot(graph)

    if args.output:
        out = Path(args.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(rendered + "\n", encoding="utf-8")
        success(f"{args.format} topology written to {out}")
        return 0

    console.print(rendered)
    return 0


__all__ = ["add_parser", "run"]
