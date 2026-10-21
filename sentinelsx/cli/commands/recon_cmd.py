"""Reconnaissance CLI command (``sentinelsx recon``)."""

from __future__ import annotations

from ...modules.recon import Recon
from .._console import console, error, print_json, section, warn
from .._errors import exit_code_for


def add_parser(subparsers) -> None:
    """Register the ``recon`` subcommand."""
    parser = subparsers.add_parser(
        "recon",
        help="run reconnaissance against a target (Strix-like)",
        description=(
            "Perform reconnaissance against a target: passive and active "
            "subdomain enumeration, DNS record resolution, WHOIS lookups, "
            "DNS zone transfer attempts and web technology fingerprinting."
        ),
    )
    parser.add_argument(
        "--target",
        required=True,
        help="IP address or domain (a URL is stripped to its host)",
    )
    parser.add_argument(
        "--passive",
        action="store_true",
        help="passive subdomain enumeration (crt.sh/HackerTarget)",
    )
    parser.add_argument(
        "--active",
        action="store_true",
        help="active subdomain brute force (wordlist DNS)",
    )
    parser.add_argument(
        "--zone-transfer", action="store_true", help="attempt a DNS zone transfer"
    )
    parser.add_argument(
        "--dns", action="store_true", help="resolve A/AAAA/MX/NS/TXT/SOA/CNAME records"
    )
    parser.add_argument(
        "--whois", action="store_true", help="retrieve WHOIS registration data"
    )
    parser.add_argument(
        "--tech", metavar="URL", help="fingerprint technologies at a URL"
    )
    parser.add_argument(
        "--wordlist", metavar="PATH", help="custom wordlist for --active"
    )
    parser.add_argument(
        "--dns-security",
        action="store_true",
        help="check SPF/DMARC, DNSSEC and DNSBL reputation (pure DNS queries)",
    )
    parser.add_argument(
        "--proxy",
        metavar="URL",
        help="outbound HTTP/SOCKS proxy for module lookups (e.g. http://127.0.0.1:8080)",
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help="persist findings (zone transfer, technologies, DNS security) into the findings table",
    )
    parser.add_argument(
        "--scope",
        metavar="PATH",
        help="engagement scope YAML: refuse to run unless the target is authorised",
    )
    parser.add_argument("--json", action="store_true", help="print raw JSON output")
    parser.set_defaults(func=run)


def _enforce_scope(args) -> None:
    """Refuse to run when --scope is given and the target is not authorised."""
    from ...core.scope import enforce_scope

    enforce_scope(getattr(args, "scope", None), args.target)


def run(args) -> int:
    """Execute the recon command. Returns exit code."""
    try:
        from ...core.http_proxy import set_proxy
        from ...core.utils import normalize_target

        set_proxy(getattr(args, "proxy", None))
        args.target = normalize_target(args.target)
        _enforce_scope(args)
        result = Recon().run(
            args.target,
            passive=args.passive,
            active=args.active,
            zone_transfer=args.zone_transfer,
            dns=args.dns,
            whois=args.whois,
            tech=args.tech,
            wordlist_path=args.wordlist,
            dns_security=getattr(args, "dns_security", False),
        )
    except Exception as exc:  # noqa: BLE001 - surface validation errors
        error(str(exc))
        return exit_code_for(exc)

    from ...core.plugins import emit

    emit("after_recon", result)

    if getattr(args, "save", False):
        from ...core.finding_map import persist_results

        saved = persist_results("recon", result)
        if saved < 0:
            from ...core.findings import last_persistence_error

            warn(
                "could not persist the findings: "
                + (last_persistence_error() or "unknown error")
            )
            return 1

    if args.json:
        print_json(result)
        return 0

    section(f"Reconnaissance results for {result['target']}")

    def _subdomains(key: str, label: str) -> None:
        if result.get(key):
            console.print(f"[bold cyan]{label} ({len(result[key])}):[/bold cyan]")
            console.print("  " + ", ".join(result[key]))

    _subdomains("subdomains_passive", "Passive subdomains")
    _subdomains("subdomains_active", "Active subdomains")

    if result.get("zone_transfer"):
        console.print("[bold cyan]Zone transfer records:[/bold cyan]")
        for record in result["zone_transfer"]:
            console.print(f"  {record}")

    if result.get("dns"):
        console.print("[bold cyan]DNS records:[/bold cyan]")
        for rtype, values in result["dns"].items():
            console.print(f"  [dim]{rtype}:[/dim] {', '.join(values)}")

    if result.get("whois"):
        w = result["whois"]
        if "error" not in w:
            console.print("[bold cyan]WHOIS:[/bold cyan]")
            if w.get("source") == "rdap":
                console.print("  [dim]source:[/dim] RDAP over HTTPS (port-43 registry unreachable)")
            for key in (
                "registrar",
                "creation_date",
                "expiration_date",
                "name_servers",
                "status",
                "emails",
                "country",
            ):
                if w.get(key):
                    val = ", ".join(w[key]) if isinstance(w[key], list) else w[key]
                    console.print(f"  [dim]{key}:[/dim] {val}")
        elif w.get("error"):
            console.print("[bold cyan]WHOIS:[/bold cyan]")
            console.print(f"  [yellow]{w['error']}[/yellow]")

    if result.get("technologies"):
        console.print("[bold cyan]Technologies:[/bold cyan]")
        for tech in result["technologies"].get("technologies", []):
            console.print(f"  {tech['name']} [dim]({tech['category']})[/dim]")

    if result.get("dns_security"):
        _print_dns_security(result["dns_security"])

    if result.get("errors"):
        console.print("[bold yellow]Notes:[/bold yellow]")
        for err in result["errors"]:
            console.print(f"  [yellow]![/yellow] {err}")
    return 0


def _print_dns_security(dsec: dict) -> None:
    """Render the ``--dns-security`` report section."""
    console.print("[bold cyan]DNS security:[/bold cyan]")
    spf = dsec.get("spf") or {}
    dmarc = dsec.get("dmarc") or {}
    dnssec = dsec.get("dnssec") or {}
    dnsbl = dsec.get("dnsbl") or {}

    if spf.get("present"):
        console.print(f"  SPF: [green]present[/green] [dim]{spf['record']}[/dim]")
        if spf.get("multiple"):
            console.print("  [yellow]![/yellow] multiple SPF records (RFC 7208 permerror)")
    else:
        console.print("  SPF: [red]missing[/red] [dim](sender spoofing possible)[/dim]")

    if dmarc.get("present"):
        color = "green" if dmarc.get("policy") == "reject" else "yellow"
        console.print(
            f"  DMARC: [{color}]present[/] policy [dim]{dmarc.get('policy') or 'none'}[/dim]"
        )
    else:
        console.print("  DMARC: [red]missing[/red] [dim](no reporting policy)[/dim]")

    console.print(
        f"  DNSSEC: {'[green]signed[/green]' if dnssec.get('signed') else '[yellow]unsigned[/yellow]'}"
        f" [dim]({dnssec.get('dnskey_count', 0)} DNSKEY records)[/dim]"
    )

    listed_map = dnsbl.get("listed") or {}
    if listed_map:
        for ip, listings in listed_map.items():
            bad = [zone for zone, hit in listings.items() if hit]
            if bad:
                console.print(f"  DNSBL {ip}: [red]listed[/red] ({', '.join(bad)})")
            else:
                console.print(f"  DNSBL {ip}: [dim]not listed[/dim]")
    elif dnsbl.get("ips") is not None:
        console.print("  DNSBL: [dim]no A records to check[/dim]")
