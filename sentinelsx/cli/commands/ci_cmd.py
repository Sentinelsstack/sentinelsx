"""CI mode (``sentinelsx ci``).

Loads a results file produced by any module (scan JSON, webapp output,
defensive assessment, ...) maps it to canonical findings and fails the
process when findings reach a severity threshold. Useful as a pipeline
gate::

    sentinelsx ci --input scan.json --fail-on high --format sarif --output scan.sarif
"""

from __future__ import annotations

import json
from pathlib import Path

from ...core.finding_map import ADAPTERS, results_to_findings
from ...core.findings import SEVERITY_RANK, Finding, normalise_severity, summarize
from ...core.sarif import build_sarif
from .._console import console, error, print_json, print_table, section, success

#: Order of adapter candidates for auto module detection.
_ADAPTER_ORDER = ("scan", "webapp", "defensive", "recon", "password")


def add_parser(subparsers) -> None:
    """Register the ``ci`` subcommand."""
    parser = subparsers.add_parser(
        "ci",
        help="pipeline gate: map a results file to findings and fail on threshold",
        description=(
            "Continuous-mode wrapper: convert a saved results JSON into "
            "canonical findings, print a summary and exit non-zero when "
            "findings at or above --fail-on exist. --format sarif emits a "
            "GitHub/GitLab-consumable SARIF file."
        ),
    )
    parser.add_argument("--input", required=True, metavar="PATH", help="results JSON file")
    parser.add_argument(
        "--module",
        choices=["auto", *_ADAPTER_ORDER],
        default="auto",
        help="which adapter maps the file (default: auto-detect)",
    )
    parser.add_argument(
        "--fail-on",
        choices=["none", "info", "low", "medium", "high", "critical"],
        default="high",
        help="severity threshold to fail on (CI exit code 1); default high",
    )
    parser.add_argument(
        "--format",
        choices=["table", "json", "sarif"],
        default="table",
        help="output format; sarif writes SARIF 2.1.0 (also needs --output)",
    )
    parser.add_argument(
        "--output", metavar="PATH", help="write the --format output to a file"
    )
    parser.add_argument(
        "--respect-triage",
        action="store_true",
        help=(
            "drop findings whose persisted fingerprint an operator already "
            "triaged away (false_positive/accepted/closed) before gating"
        ),
    )
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the ci command. Returns 0 ok / 1 threshold / 2 input error."""
    try:
        data = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        error(f"could not read input {args.input}: {exc}")
        return 2

    module = args.module
    if module == "auto":
        module = _detect_module(data)
        if module is None:
            error(
                "could not detect a mappable module for this input; "
                "pass --module explicitly"
            )
            return 2

    findings = results_to_findings(module, data)
    if module == "scan":
        # CVE correlation is scan-specific; unify it with the port mapping
        from ...core.cve import correlate_scan
        from ...core.findings import dedupe

        findings = dedupe(findings + correlate_scan(data))
    if not findings:
        # A broken adapter must never look like a clean target.
        from ...core.finding_map import last_mapping_error

        mapping_error = last_mapping_error()
        if mapping_error:
            error(f"could not map the {module} results into findings: {mapping_error}")
            return 2
        success("no findings found in the input")
        return 0

    suppressed = 0
    if getattr(args, "respect_triage", False):
        from ...core.findings import split_triaged

        findings, triaged = split_triaged(findings)
        suppressed = len(triaged)
        if suppressed:
            console.print(
                f"[dim]respect-triage: {suppressed} finding(s) already triaged "
                "away are excluded[/dim]"
            )
        if not findings:
            _emit(args.format, args.output, findings)
            success(f"all {suppressed} finding(s) were already triaged away")
            return 0

    summary = summarize(findings)
    _emit(args.format, args.output, findings)

    if args.format == "table":
        section(f"CI findings ({module})")
        print_table(
            ["Severity", "Count"],
            [
                (name.upper(), count)
                for name, count in summary["by_severity"].items()
                if count
            ],
            title=f"{summary['total']} total",
        )
        print_table(
            ["Severity", "Target", "Port", "Finding"],
            [
                (
                    f.severity.upper(),
                    f.target or "-",
                    f.port if f.port is not None else "-",
                    f.title,
                )
                for f in sorted(findings, key=lambda x: -x.rank())
            ],
        )

    if args.fail_on == "none":
        return 0
    threshold = SEVERITY_RANK[normalise_severity(args.fail_on)]
    breached = [f for f in findings if f.rank() >= threshold]
    if breached:
        console.print(
            f"[red]fail: {len(breached)} finding(s) at or above {args.fail_on}[/red]"
        )
        return 1
    success(f"under threshold {args.fail_on}")
    return 0


def _detect_module(data) -> str | None:
    """Pick the first adapter that produces findings for this dict.

    With zero findings everywhere, fall back to a structural guess so empty
    results still map to their family (``ci`` should approve them, not
    error).
    """
    if not isinstance(data, dict):
        return None
    best: tuple[str, int] | None = None
    for name in _ADAPTER_ORDER:
        try:
            count = len(ADAPTERS[name](data))
        except Exception:  # noqa: BLE001 - try other adapters
            count = 0
        if count and (best is None or count > best[1]):
            best = (name, count)
    if best is not None:
        return best[0]
    for key, name in (
        ("ports", "scan"),
        ("hosts", "scan"),
        ("technologies", "recon"),
        ("zone_transfer", "recon"),
        ("credentials", "password"),
        ("cracked", "password"),
        ("checks", "defensive"),
        ("crawl", "webapp"),
    ):
        if key in data:
            return name
    return None


def _emit(fmt: str, output: str | None, findings: list[Finding]) -> None:
    """Write the selected output format (json/sarif)."""
    if fmt == "table":
        return
    payload = build_sarif(findings) if fmt == "sarif" else [f.to_dict() for f in findings]
    text = json.dumps(payload, indent=2)
    if output:
        Path(output).write_text(text, encoding="utf-8")
        console.print(f"[dim]wrote {len(findings)} finding(s) to {output}[/dim]")
    else:
        print_json(payload)
