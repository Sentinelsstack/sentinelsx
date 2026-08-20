"""Network scan CLI command (``sentinelsx scan``)."""

from __future__ import annotations

from ...core.utils import parse_port_spec
from ...modules.network import NetworkScanner
from .._console import console, error, print_json, print_table, section


def add_parser(subparsers) -> None:
    """Register the ``scan`` subcommand."""
    parser = subparsers.add_parser(
        "scan", help="run a native network scan (NMAP-like)"
    )
    parser.add_argument("--target", required=True, help="IP address or hostname")
    parser.add_argument("--ports", default="1-1000", help="port spec (e.g. 1-1000,22,80)")
    parser.add_argument("--scan-type", default="connect",
                        choices=["connect", "syn", "ack", "udp"],
                        help="scan technique (connect needs no privileges)")
    parser.add_argument("--timeout", type=float, default=None,
                        help="per-probe timeout in seconds")
    parser.add_argument("--version-detect", action="store_true",
                        help="grab banners on open ports")
    parser.add_argument("--os-fingerprint", action="store_true",
                        help="heuristic OS guess from SYN-ACK TTL/window")
    parser.add_argument("--no-persist", action="store_true",
                        help="do not write results to the database")
    parser.add_argument("--json", action="store_true", help="print raw JSON output")
    parser.set_defaults(func=run)


def run(args) -> None:
    """Execute the scan command."""
    try:
        port_count = len(parse_port_spec(args.ports))
    except ValueError as exc:
        error(str(exc))
        return

    console.print(
        f"[bold cyan]Scanning[/bold cyan] {args.target} ({args.scan_type}, "
        f"{port_count} ports)"
    )
    try:
        scanner = NetworkScanner(persist=not args.no_persist)
        result = scanner.scan(
            args.target,
            ports=args.ports,
            scan_type=args.scan_type,
            timeout=args.timeout,
            version_detect=args.version_detect,
            os_fingerprint=args.os_fingerprint,
        )
    except Exception as exc:  # noqa: BLE001 - surface validation/privilege errors
        error(str(exc))
        return

    if args.json:
        print_json(result.as_dict())
        return

    section(f"Results for {result.target}")
    for host in result.hosts:
        open_ports = host.open_ports()
        os_line = f" | OS: {host.os_guess}" if host.os_guess else ""
        print_table(
            ["Port", "State", "Service", "Banner"],
            [
                (p.number, p.state, p.service or "-", (p.banner or "")[:60])
                for p in host.ports
            ],
            title=f"{host.address}{os_line}",
        )
        console.print(
            f"[green]{len(open_ports)} open[/green] / "
            f"[yellow]{len(host.ports) - len(open_ports)} closed/filtered[/yellow]"
        )
    if result.raw.get("duration") is not None:
        console.print(f"[dim]scan completed in {result.raw['duration']}s[/dim]")