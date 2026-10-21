"""Plugin management CLI command (``sentinelsx plugins``)."""

from __future__ import annotations

from ...core import plugins as plugins_core
from .._console import console, print_json, print_table


def add_parser(subparsers) -> None:
    """Register the ``plugins`` subcommand."""
    parser = subparsers.add_parser(
        "plugins",
        help="list discovered plugins and their event subscriptions",
        description=(
            "Discover plugins in the plugin directory (default: the "
            "bundled 'plugins' folder, override with SENTINELSX_PLUGIN_DIR "
            "or --dir). Plugins implement setup(api) and subscribe to "
            "framework events such as after_scan/after_recon/after_webapp."
        ),
    )
    parser.add_argument(
        "--dir",
        metavar="PATH",
        help="plugin directory to load from (overrides SENTINELSX_PLUGIN_DIR)",
    )
    parser.add_argument("--json", action="store_true", help="print machine-readable JSON")
    parser.add_argument(
        "--check",
        action="store_true",
        help="exit 1 when any plugin failed to load (CI gate)",
    )
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the plugins command. Returns exit code."""
    found = plugins_core.load_all(getattr(args, "dir", None))
    directory = str(plugins_core.plugin_dir(getattr(args, "dir", None)))
    failed = [p for p in found if p.error]

    if getattr(args, "json", False):
        print_json(
            {
                "directory": directory,
                "api_version": plugins_core.API_VERSION,
                "supported_api_versions": list(plugins_core.SUPPORTED_API_VERSIONS),
                "events": list(plugins_core.EVENTS),
                "plugins": [p.as_dict() for p in found],
                "failed": len(failed),
            }
        )
        return 1 if failed and getattr(args, "check", False) else 0

    console.print(
        f"[bold cyan]Plugin directory:[/bold cyan] {directory} "
        f"[dim](API v{plugins_core.API_VERSION})[/dim]"
    )
    if not found:
        console.print("  [dim]no plugins found (drop *.py files implementing setup(api))[/dim]")
        return 0
    print_table(
        ["Plugin", "Version", "API", "Events", "Config", "Status"],
        [
            (
                p.name,
                p.version,
                f"v{p.api_version}",
                ", ".join(p.events) or "-",
                f"{len(p.config)} key(s)" if p.config else "-",
                (
                    f"[red]{p.error}[/red]"
                    if p.error
                    else (
                        f"[yellow]config: {p.config_error}[/yellow]"
                        if p.config_error
                        else "[green]loaded[/green]"
                    )
                ),
            )
            for p in found
        ],
    )
    if failed and getattr(args, "check", False):
        return 1
    return 0


__all__ = ["add_parser", "run"]
