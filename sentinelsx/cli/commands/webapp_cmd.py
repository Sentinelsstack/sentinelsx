"""Web application testing CLI command (``sentinelsx webapp``)."""

from __future__ import annotations

from ...modules.web import WebApp
from .._console import console, error, print_json, section, status, warn
from .._errors import exit_code_for


def add_parser(subparsers) -> None:
    """Register the ``webapp`` subcommand."""
    parser = subparsers.add_parser(
        "webapp",
        help="web application testing (crawl, scan, dirs, WAF)",
        description=(
            "Test a web application: crawl pages and forms, probe for "
            "reflected XSS, error-based SQLi, LFI and open redirects, "
            "check security headers, enumerate directories and "
            "fingerprint a WAF. Authorised targets only."
        ),
    )
    parser.add_argument(
        "--target", required=True, help="base URL (e.g. http://host:8080)"
    )
    parser.add_argument("--crawl", action="store_true", help="crawl pages and forms")
    parser.add_argument(
        "--scan",
        action="store_true",
        default=True,
        help="run vulnerability probes (default on)",
    )
    parser.add_argument(
        "--no-scan", action="store_true", help="disable the vulnerability probes"
    )
    parser.add_argument(
        "--dirs", action="store_true", help="enumerate directories/files"
    )
    parser.add_argument("--waf", action="store_true", help="fingerprint a WAF")
    parser.add_argument(
        "--max-pages", type=int, default=30, metavar="N", help="crawl page limit"
    )
    parser.add_argument("--wordlist", metavar="PATH", help="custom wordlist for --dirs")
    parser.add_argument(
        "--extensions",
        metavar="EXTS",
        help="comma-separated suffixes for --dirs (e.g. .php,.bak)",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.0,
        metavar="SEC",
        help="delay between crawl requests",
    )
    parser.add_argument(
        "--allow-subdomains", action="store_true", help="also follow subdomain links"
    )
    parser.add_argument(
        "--save",
        action="store_true",
        help="persist findings into the findings table (view via `sentinelsx findings`)",
    )
    parser.add_argument(
        "--scope",
        metavar="PATH",
        help="engagement scope YAML: refuse to run unless the target is authorised",
    )
    parser.add_argument(
        "--proxy",
        metavar="URL",
        help="outbound HTTP/SOCKS proxy for all web-app requests (e.g. http://127.0.0.1:8080)",
    )
    parser.add_argument("--json", action="store_true", help="print raw JSON output")
    parser.set_defaults(func=run)


def _enforce_scope(args) -> None:
    """Refuse to run when --scope is given and the target is not authorised."""
    from ...core.scope import enforce_scope

    enforce_scope(getattr(args, "scope", None), args.target)


def run(args) -> int:
    """Execute the webapp command. Returns exit code."""
    try:
        from ...core.http_proxy import apply_to, set_proxy

        set_proxy(getattr(args, "proxy", None))
        from ...modules.web.crawler import SESSION

        apply_to(SESSION)
        _enforce_scope(args)
        with status("Running web application tests…"):
            result = WebApp().run(
                args.target,
                crawl=args.crawl,
                scan=not args.no_scan,
                dirs=args.dirs,
                waf=args.waf,
                max_pages=args.max_pages,
                wordlist=args.wordlist,
                extensions=(
                    [e.strip() for e in args.extensions.split(",") if e.strip()]
                    if args.extensions
                    else None
                ),
                delay=args.delay,
                allow_subdomains=args.allow_subdomains,
            )
    except Exception as exc:  # noqa: BLE001 - surface validation errors
        error(str(exc))
        return exit_code_for(exc)

    from ...core.plugins import emit

    emit("after_webapp", result)

    if getattr(args, "save", False):
        from ...core.finding_map import persist_results

        saved = persist_results("webapp", result)
        if saved < 0:
            from ...core.findings import last_persistence_error

            warn(
                "could not persist the findings: "
                + (last_persistence_error() or "unknown error")
            )
            return 1
        console.print(f"[dim]{saved} finding(s) saved to the findings table[/dim]")

    if args.json:
        print_json(result)
        return 0

    section(f"Web application results for {result['target']}")

    crawl_result = result.get("crawl") or {}
    if crawl_result:
        pages = crawl_result.get("pages", [])
        console.print(f"[bold cyan]Pages crawled:[/bold cyan] {len(pages)}")
        for page in pages[:10]:
            console.print(f"  {page}")
        if len(pages) > 10:
            console.print(f"  [dim]… and {len(pages) - 10} more[/dim]")
        forms = crawl_result.get("forms", [])
        if forms:
            console.print(f"[bold cyan]Forms:[/bold cyan] {len(forms)}")
            for form in forms[:5]:
                fields = (
                    ", ".join(f["name"] or "-" for f in form["fields"]) or "(no fields)"
                )
                console.print(
                    f"  [{form['method'].upper()}] {form['action']} [dim]({fields})[/dim]"
                )
        emails = crawl_result.get("emails", [])
        if emails:
            console.print(f"[bold cyan]E-mails:[/bold cyan] {', '.join(emails)}")

    findings = result.get("findings", [])
    if findings:
        console.print(f"\n[bold cyan]Findings ({len(findings)}):[/bold cyan]")
        for f in findings:
            severity = f.get("severity", "info")
            colour = {"critical": "red", "high": "red", "medium": "yellow"}.get(
                severity, "dim"
            )
            console.print(
                f"  [{colour}][{severity.upper()}][/{colour}] "
                f"{f['type']}  [dim]{f['url']}  param={f['param'] or '-'}[/dim]"
            )
            console.print(f"      {f['evidence']}")
    else:
        console.print("\n[dim]No vulnerability findings.[/dim]")

    directories = result.get("directories")
    if directories:
        found = directories.get("found", [])
        forbidden = directories.get("forbidden", [])
        console.print(
            f"\n[bold cyan]Directories:[/bold cyan] {len(found)} found, "
            f"{len(forbidden)} forbidden "
            f"({directories.get('checked', 0)} checked, "
            f"{directories.get('soft404', 0)} soft-404 filtered)"
        )
        for hit in found[:15]:
            console.print(f"  [{hit['status']}] /{hit['path']}")
        for hit in forbidden[:5]:
            warn(f"  [{hit['status']}] /{hit['path']}")

    waf_result = result.get("waf")
    if waf_result is not None:
        if waf_result.get("detected"):
            warn(
                f"WAF detected: {waf_result.get('waf')} — "
                f"{'; '.join(waf_result.get('evidence', []))}"
            )
        else:
            console.print("[dim]No WAF fingerprint matched.[/dim]")

    if result.get("errors"):
        console.print("[bold yellow]Notes:[/bold yellow]")
        for err in result["errors"]:
            console.print(f"  [yellow]![/yellow] {err}")
    return 0
