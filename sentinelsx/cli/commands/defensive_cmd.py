"""Defensive CLI command (``sentinelsx defensive``)."""

from __future__ import annotations

from pathlib import Path

from ...modules.defensive import DefensiveManager
from .._console import error, print_json, print_table, section, warn


def add_parser(subparsers) -> None:
    """Register the ``defensive`` subcommand."""
    parser = subparsers.add_parser(
        "defensive", help="vulnerability assessment, hardening and threat detection"
    )
    parser.add_argument(
        "--action",
        required=True,
        choices=["assess", "harden", "analyze-log", "detect"],
        help="which defensive operation to run",
    )
    parser.add_argument(
        "--scan-result",
        metavar="PATH",
        help="scan result JSON file (for assess/harden)",
    )
    parser.add_argument("--data", help="input data to scan (for detect)")
    parser.add_argument(
        "--log-file", metavar="PATH", help="log file to analyze (for analyze-log)"
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help=(
            "persist assessment findings into the findings table "
            "(assess action; view via `sentinelsx findings`)"
        ),
    )
    parser.add_argument("--json", action="store_true", help="print raw JSON output")
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the defensive command. Returns exit code."""
    manager = DefensiveManager()
    try:
        if args.action == "detect":
            if args.data is None:
                error("--data is required for 'detect'")
                return 1
            if not args.json:
                section("Web attack detection")
            result = {"attacks": manager.detect_web_attacks(args.data)}
        elif args.action == "analyze-log":
            if not args.log_file:
                error("--log-file is required for 'analyze-log'")
                return 1
            if not args.json:
                section("Log analysis")
            result = manager.analyze_log(_load_log_lines(args.log_file))
        else:  # assess / harden
            if not args.scan_result:
                error("--scan-result is required for 'assess'/'harden'")
                return 1
            scan = _load_json_file(args.scan_result)
            if args.action == "harden":
                if not args.json:
                    section("Hardening checks")
                result = manager.harden(scan)
            else:
                if not args.json:
                    section("Vulnerability assessment")
                result = manager.assess(scan)
    except Exception as exc:  # noqa: BLE001 - surface validation errors
        error(str(exc))
        return 1

    if getattr(args, "save", False) and args.action == "assess":
        from ...core.finding_map import persist_results

        run_target = str(scan.get("target") or "") if isinstance(scan, dict) else ""
        saved = persist_results(
            "defensive", result, target=run_target, options={"action": args.action}
        )
        if saved < 0:
            from ...core.findings import last_persistence_error

            warn(
                "could not persist the findings: "
                + (last_persistence_error() or "unknown error")
            )
            return 1

    # plugins may inspect (and enrich) the assessment
    from ...core.plugins import emit

    emit("after_defensive", result)

    if args.json:
        print_json(result)
        return 0

    if args.action == "detect":
        print_table(
            ["Attack", "Severity", "Matched"],
            [(a["attack"], a["severity"], a["matched"]) for a in result["attacks"]],
            title="Detected attack patterns",
        )
        return 0

    if args.action == "analyze-log":
        print_json(result)
        return 0

    if args.action == "harden":
        for check in result.get("checks", []):
            print_table(
                ["Field", "Value"],
                [
                    ("check", check.get("check")),
                    ("status", check.get("status")),
                    ("finding", check.get("finding")),
                    ("recommendation", check.get("recommendation")),
                ],
            )
        return 0

    summary = result.get("summary")
    total = summary.get("total", 0) if isinstance(summary, dict) else 0
    print_table(
        ["Host", "Port", "Vulnerability", "Severity", "CVSS", "Remediation"],
        [
            (
                f.get("host", ""),
                f.get("port", ""),
                f.get("name", ""),
                f.get("severity", ""),
                f.get("cvss", ""),
                f.get("remediation", ""),
            )
            for f in result.get("findings", [])
        ],
        title=f"Vulnerability findings ({total})",
    )
    return 0


def _load_json_file(path: str):
    import json

    with Path(path).open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _load_log_lines(path: str) -> list:
    text = Path(path).read_text(encoding="utf-8", errors="ignore")
    lines = [line for line in text.splitlines() if line.strip()]
    # Try parsing JSON lines; fall back to raw strings.
    import json

    entries = []
    for line in lines:
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            entries.append(line)
    return entries
