"""Reconnaissance CLI command (``sentinelsx recon``)."""

from __future__ import annotations

from ...modules.recon import Recon
from .._console import console, error, print_json, section


def add_parser(subparsers) -> None:
    """Register the ``recon`` subcommand."""
    parser = subparsers.add_parser(
        "recon", help="run reconnaissance against a target (Strix-like)"
    )
    parser.add_argument("--target", required=True, help="IP address or domain")
    parser.add_argument("--passive", action="store_true",
                        help="passive subdomain enumeration (crt.sh/HackerTarget)")
    parser.add_argument("--active", action="store_true",
                        help="active subdomain brute force (wordlist DNS)")
    parser.add_argument("--zone-transfer", action="store_true",
                        help="attempt a DNS zone transfer")
    parser.add_argument("--dns", action="store_true",
                        help="resolve A/AAAA/MX/NS/TXT/SOA/CNAME records")
    parser.add_argument("--whois", action="store_true",
                        help="retrieve WHOIS registration data")
    parser.add_argument("--tech", metavar="URL",
                        help="fingerprint technologies at a URL")
    parser.add_argument("--wordlist", metavar="PATH",
                        help="custom wordlist for --active")
    parser.add_argument("--json", action="store_true",
                        help="print raw JSON output")
    parser.set_defaults(func=run)


def run(args) -> None:
    """Execute the recon command."""
    try:
        result = Recon().run(
            args.target,
            passive=args.passive,
            active=args.active,
            zone_transfer=args.zone_transfer,
            dns=args.dns,
            whois=args.whois,
            tech=args.tech,
            wordlist_path=args.wordlist,
        )
    except Exception as exc:  # noqa: BLE001 - surface validation errors
        error(str(exc))
        return

    if args.json:
        print_json(result)
        return

    section(f"Reconnaissance results for {result['target']}")

    def _subdomains(key: str, label: str) -> None:
        if key in result and result[key]:
            console.print(f"[bold cyan]{label} ({len(result[key])}):[/bold cyan]")
            console.print("  " + ", ".join(result[key]))

    _subdomains("subdomains_passive", "Passive subdomains")
    _subdomains("subdomains_active", "Active subdomains")

    if "zone_transfer" in result and result["zone_transfer"]:
        console.print("[bold cyan]Zone transfer records:[/bold cyan]")
        for record in result["zone_transfer"]:
            console.print(f"  {record}")

    if "dns" in result and result["dns"]:
        console.print("[bold cyan]DNS records:[/bold cyan]")
        for rtype, values in result["dns"].items():
            console.print(f"  [dim]{rtype}:[/dim] {', '.join(values)}")

    if "whois" in result and result["whois"]:
        w = result["whois"]
        if "error" not in w:
            console.print("[bold cyan]WHOIS:[/bold cyan]")
            for key in ("registrar", "creation_date", "expiration_date", "country"):
                if w.get(key):
                    console.print(f"  [dim]{key}:[/dim] {w[key]}")

    if "technologies" in result and result["technologies"]:
        console.print("[bold cyan]Technologies:[/bold cyan]")
        for tech in result["technologies"].get("technologies", []):
            console.print(f"  {tech['name']} [dim]({tech['category']})[/dim]")

    if result.get("errors"):
        console.print("[bold yellow]Notes:[/bold yellow]")
        for err in result["errors"]:
            console.print(f"  [yellow]![/yellow] {err}")