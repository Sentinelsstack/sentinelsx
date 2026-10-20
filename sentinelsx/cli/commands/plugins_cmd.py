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
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the plugins command. Returns exit code."""
    found = plugins_core.load_all(getattr(args, "dir", None))
    directory = str(plugins_core.plugin_dir(getattr(args, "dir", None)))

    if getattr(args, "json", False):
        print_json(
            {
                "directory": directory,
                "plugins": [
                    {
                        "name": p.name,
                        "version": p.version,
                        "description": p.description,
                        "path": p.path,
                        "events": p.events,
                        "error": p.error,
                    }
                    for p in found
                ],
            }
        )
        return 0

    console.print(f"[bold cyan]Plugin directory:[/bold cyan] {directory}")
    if not found:
        console.print("  [dim]no plugins found (drop *.py files implementing setup(api))[/dim]")
        return 0
    print_table(
        ["Plugin", "Version", "Events", "Status"],
        [
            (
                p.name,
                p.version,
                ", ".join(p.events) or "-",
                f"[red]{p.error}[/red]" if p.error else "[green]loaded[/green]",
            )
            for p in found
        ],
    )
    return 0


__all__ = ["add_parser", "run"]
