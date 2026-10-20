"""Findings CLI command (``sentinelsx findings``).

Views the canonical, cross-module findings persisted in the ``findings``
table (network scans persist automatically; ``webapp``, ``recon``,
``password`` and ``defensive`` opt in with ``--save``).
"""

from __future__ import annotations

from ...core.findings import SEVERITIES, Finding, load_findings, summarize
from .._console import console, error, print_json, print_table, section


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
        "--limit", type=int, default=100, metavar="N", help="max rows (default 100)"
    )
    parser.add_argument("--json", action="store_true", help="print raw JSON output")
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the findings command. Returns exit code."""
    try:
        findings = load_findings(
            module=args.module,
            severity=args.severity,
            target=args.target,
            category=args.category,
            limit=max(0, int(args.limit)),
        )
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(f"could not query findings: {exc}")
        return 1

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
        ["Severity", "Module", "Target", "Port", "Finding"],
        [
            (
                f.severity.upper(),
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
