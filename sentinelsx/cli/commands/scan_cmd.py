"""Network scan CLI command (``sentinelsx scan``)."""

from __future__ import annotations

from ...core.utils import parse_port_spec
from ...modules.network import NetworkScanner
from .._console import console, error, print_json, print_table, section, warn
from .._errors import EXIT_USAGE, exit_code_for


def add_parser(subparsers) -> None:
    """Register the ``scan`` subcommand."""
    parser = subparsers.add_parser(
        "scan",
        help="run a network scan without external binaries (nmap-like)",
        description=(
            "Run a native network scan against a target using TCP connect, "
            "SYN, ACK or UDP techniques with version detection, OS "
            "fingerprinting, timing templates (0-5), protocol service probes "
            "and traceroute - all without requiring the nmap binary. "
            "--use-nmap delegates to the nmap binary when installed. "
            "--discover sweeps IP/CIDR ranges for live hosts first."
        ),
    )
    parser.add_argument(
        "--target",
        required=True,
        help="IP, hostname, CIDR (10.0.0.0/24) or URL - e.g. https://site/ - scheme/path stripped, an explicit URL port is scanned too",
    )
    parser.add_argument(
        "--ports", default=None, help="port spec (e.g. 1-1000,22,80); default 1-1000"
    )
    parser.add_argument(
        "--scan-type",
        default="connect",
        choices=["connect", "syn", "ack", "udp"],
        help="scan technique (connect needs no privileges)",
    )
    parser.add_argument(
        "--timeout", type=float, default=None, help="per-probe timeout in seconds"
    )
    parser.add_argument(
        "--version-detect",
        action="store_true",
        help="grab banners and run service probes",
    )
    parser.add_argument(
        "--scripts",
        metavar="PROBES",
        help=(
            "service probes: 'default' or names like http,https,ssh,ftp,smtp,"
            "redis,mysql,vnc (with --use-nmap this selects NSE scripts/categories)"
        ),
    )
    parser.add_argument(
        "--os-fingerprint",
        action="store_true",
        help="heuristic OS guess from SYN-ACK TTL/window",
    )
    parser.add_argument(
        "--timing",
        type=int,
        choices=range(0, 6),
        metavar="T",
        help=(
            "timing template 0-5 (native: rate/parallelism control; "
            "with --use-nmap it maps to nmap -T)"
        ),
    )
    parser.add_argument(
        "--traceroute",
        action="store_true",
        help="trace the hop path to the target (native via scapy, or nmap mode)",
    )
    parser.add_argument(
        "--discover",
        action="store_true",
        help=(
            "host-discovery sweep instead of a port scan: --target accepts an "
            "IP, CIDR (e.g. 192.168.1.0/24) or hostname"
        ),
    )
    parser.add_argument(
        "--use-nmap",
        action="store_true",
        help="delegate to the nmap binary (advanced features; requires nmap installed)",
    )
    parser.add_argument(
        "--aggressive",
        action="store_true",
        help="nmap aggressive mode -A (requires --use-nmap)",
    )
    parser.add_argument(
        "--decoys",
        metavar="IPS",
        help="nmap decoy list e.g. 'ME,10.0.0.7' (requires --use-nmap)",
    )
    parser.add_argument(
        "--no-persist", action="store_true", help="do not write results to the database"
    )
    parser.add_argument(
        "--scope",
        metavar="PATH",
        help="engagement scope YAML: refuse to run unless the target is authorised",
    )
    parser.add_argument(
        "--cve",
        action="store_true",
        help=(
            "correlate banners/NSE output against the offline CVE map "
            "(findings persist with the scan; use --json for machine output)"
        ),
    )
    parser.add_argument(
        "--resume",
        metavar="TOKEN",
        help="resume an interrupted scan: a checkpoint token, or 'latest' for the newest one of this target",
    )
    parser.add_argument(
        "--chunk-size",
        type=int,
        default=2000,
        help="ports per checkpoint when resuming (default 2000)",
    )
    parser.add_argument("--json", action="store_true", help="print raw JSON output")
    parser.set_defaults(func=run)


#: Default port spec when --ports is omitted.
DEFAULT_PORTS = "1-1000"

def _enforce(args) -> None:
    """Apply the engagement scope (opt-in via --scope) if given."""
    from ...core.scope import enforce_scope

    enforce_scope(getattr(args, "scope", None), args.target)


def _run_correlation(args, raw: dict, target: str) -> int:
    """Render (non-json) + persist offline CVE correlation findings."""
    from ...core.cve import correlate_scan
    from ...core.database import latest_run_id
    from ...core.findings import save_findings

    try:
        findings = correlate_scan(raw)
    except Exception as exc:  # noqa: BLE001 - correlation is advisory
        warn(f"CVE correlation failed: {exc}")
        return -1
    if not args.json:
        section("CVE correlation")
        if not findings:
            console.print(
                "[dim]no known CVEs matched the captured banners[/dim]"
            )
        else:
            print_table(
                ["Sev", "CVE", "Product", "Port", "Evidence"],
                [
                    (
                        f.severity.upper(),
                        f.raw.get("cve", "-") if f.raw else "-",
                        f.title.split(": ", 1)[-1],
                        f.port if f.port is not None else "-",
                        f.evidence[:60],
                    )
                    for f in sorted(findings, key=lambda x: -x.rank())
                ],
                title=f"{len(findings)} possible finding(s) (offline map)",
            )
    if not args.no_persist:
        saved = save_findings(findings, run_id=latest_run_id(target))
        if saved < 0:
            from ...core.findings import last_persistence_error

            warn(
                "could not persist the findings: "
                + (last_persistence_error() or "unknown error")
            )
    return len(findings)


def run(args) -> int:
    """Execute the scan command. Returns exit code."""
    from ...core.utils import parse_target

    # URL targets (https://host:port/path) are stripped to their bare host
    # here, before scope checks/discovery/scan see the value; an explicit
    # URL port is merged into the port spec below.
    target_spec = parse_target(args.target)
    args.target = target_spec.host

    # nmap-only flags imply the nmap backend.
    if (args.aggressive or bool(args.decoys)) and not args.use_nmap:
        console.print(
            "[yellow]Note:[/yellow] nmap-specific options given - enabling --use-nmap"
        )
        args.use_nmap = True

    ports = args.ports or DEFAULT_PORTS
    if target_spec.port and target_spec.port not in parse_port_spec(ports):
        ports = f"{target_spec.port},{ports}"

    try:
        _enforce(args)
    except Exception as exc:  # noqa: BLE001 - scope/estate errors surface here
        error(str(exc))
        return exit_code_for(exc)

    if args.discover:
        return _run_discovery(args)

    try:
        port_count = len(parse_port_spec(ports))
    except ValueError as exc:
        error(str(exc))
        return EXIT_USAGE

    mode = "nmap" if args.use_nmap else args.scan_type
    if not args.json:
        console.print(
            f"[bold cyan]Scanning[/bold cyan] {args.target} ({mode}, {port_count} ports)"
        )
    try:
        scanner = NetworkScanner(persist=not args.no_persist)
        result = scanner.scan(
            args.target,
            ports=ports,
            scan_type=args.scan_type,
            timeout=args.timeout,
            version_detect=args.version_detect,
            os_fingerprint=args.os_fingerprint,
            use_nmap=args.use_nmap,
            timing=args.timing,
            scripts=args.scripts,
            aggressive=args.aggressive,
            traceroute=args.traceroute,
            decoys=args.decoys,
            resume=getattr(args, "resume", None),
            chunk_size=getattr(args, "chunk_size", 2000),
        )
    except KeyboardInterrupt:
        from ...core.resume import find_latest

        token = find_latest(args.target)
        error("scan interrupted - progress checkpointed")
        if token:
            warn(
                f"resume with: sentinelsx scan --target {args.target} "
                f"--ports {ports} --resume {token}"
            )
        return 130
    except Exception as exc:  # noqa: BLE001 - surface validation/privilege errors
        error(str(exc))
        return 1

    from ...core.plugins import emit

    emit("after_scan", result.as_dict())

    # CVE correlation: renders a table in normal mode, always persists with
    # the scan (unless --no-persist). Bound to the latest run id.
    if getattr(args, "cve", False):
        _run_correlation(args, result.raw, result.target)

    if args.json:
        print_json(result.as_dict())
        return 0

    section(f"Results for {result.target}")
    if result.raw.get("backend") == "nmap":
        cmd_line = result.raw.get("nmap_args", "")
        if cmd_line:
            console.print(f"[dim]{cmd_line}[/dim]")
    else:
        if result.raw.get("timing"):
            console.print(f"[dim]timing template {result.raw['timing']}[/dim]")
        if result.raw.get("nmap_fallback"):
            warn(
                "the nmap binary was not found on PATH - "
                "used the built-in scanner instead (drop --use-nmap for faster startup)"
            )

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

    for script in result.raw.get("scripts") or []:
        console.print(f"  [magenta]{script['id']}[/magenta] (port {script['port']})")
        for line in script["output"].splitlines()[:4]:
            console.print(f"    {line}")

    hops = result.raw.get("traceroute") or []
    if hops:
        print_table(
            ["TTL", "Address", "RTT (ms)", "Host"],
            [(h["ttl"], h["ipaddr"], h["rtt"], h["host"] or "-") for h in hops],
            title="Traceroute",
        )

    if result.raw.get("duration") is not None:
        console.print(f"[dim]scan completed in {result.raw['duration']}s[/dim]")
    return 0


def _run_discovery(args) -> int:
    """Execute the ``--discover`` sweep (CIDR allowed) and render it."""
    try:
        scanner = NetworkScanner(persist=False)
        result = scanner.discover(
            args.target,
            methods=("tcp", "icmp", "arp"),
            timing=args.timing,
        )
    except Exception as exc:  # noqa: BLE001 - surface validation errors
        error(str(exc))
        return 1

    if args.json:
        print_json(result)
        return 0

    section(f"Host discovery for {result['target']}")
    console.print(
        f"[bold cyan]Alive:[/bold cyan] {len(result['alive'])} of {result['scanned']} addresses"
    )
    if result["alive"]:
        print_table(
            ["IP", "RTT (ms)", "Methods", "Hostname", "MAC"],
            [
                (
                    r["ip"],
                    round(r["rtt"], 2) if r.get("rtt") else "-",
                    "+".join(r.get("methods", [])) or "-",
                    r.get("hostname") or "-",
                    r.get("mac") or "-",
                )
                for r in result["alive"]
            ],
        )
        console.print("[dim]then: sentinelsx scan --target <ip> --ports 1-1000[/dim]")
    for note in result["notes"]:
        warn(note)
    return 0
