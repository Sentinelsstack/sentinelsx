"""SentinelsX command-line entry point.

Usage::

    python -m sentinelsx.cli.main --help
    python -m sentinelsx.cli.main recon --target example.com --passive
"""

from __future__ import annotations

import argparse
import sys

from . import __version__
from ._console import console, error, set_verbose, show_banner
from .commands import add_subparsers

EPILOG = """
examples:
  sentinelsx recon --target example.com --passive --dns --whois
  sentinelsx scan --target 192.168.1.1 --ports 1-1000 --version-detect
  sentinelsx scan --target 10.0.0.5 --scan-type syn
  sentinelsx scan --target 10.0.0.5 --use-nmap --timing 4 --version-detect
  sentinelsx webapp --target http://127.0.0.1:8080 --crawl --dirs --waf
  sentinelsx exploit --list
  sentinelsx transform "SGVsbG8=" --recipe from_base64,to_hex
  sentinelsx defensive --action assess --scan-result scan.json
  sentinelsx report --input scan.json --format html --output report.html
  sentinelsx admin init-vault --master-password 'change-me'

authorized use only - scan or exploit only systems you own or are
explicitly authorised to test.
"""


def build_parser() -> argparse.ArgumentParser:
    """Construct the top-level argument parser with all subcommands."""
    parser = argparse.ArgumentParser(
        prog="sentinelsx",
        description=(
            "SentinelsX - a comprehensive, secure penetration-testing framework "
            "(reconnaissance, scanning, exploitation, transformation, defensive)."
        ),
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--version", action="version", version=f"sentinelsx {__version__}"
    )
    parser.add_argument("--verbose", action="store_true", help="enable verbose output")
    parser.add_argument(
        "--config", metavar="PATH", help="path to settings.yaml (overrides the default)"
    )
    parser.add_argument(
        "--vault-password",
        metavar="PASSWORD",
        help="master password to unlock the vault",
    )

    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")
    add_subparsers(subparsers)
    return parser


def main(argv: list | None = None) -> int:
    """Run the CLI and return a process exit code."""
    parser = build_parser()
    args = parser.parse_args(argv)

    if not getattr(args, "command", None):
        show_banner()
        parser.print_help()
        return 0

    set_verbose(args.verbose)
    if getattr(args, "config", None):
        _apply_config_override(args.config)

    try:
        exit_code = args.func(args)
        if exit_code is None:
            exit_code = 0
        return exit_code
    except KeyboardInterrupt:
        console.print("\n[yellow]interrupted[/yellow]")
        return 130
    except Exception as exc:  # noqa: BLE001 - top-level safety net
        error(f"{exc}")
        return 1


def _apply_config_override(config_path: str) -> None:
    """Point the Config at a custom settings.yaml (see core.config)."""
    from pathlib import Path

    from ..core.config import Config, set_config_dir

    path = Path(config_path)
    if not path.is_file():
        raise FileNotFoundError(f"config file not found: {config_path}")
    # Every Config() built afterwards (in this process) now reads this file.
    set_config_dir(path)
    Config()  # fail early if the file cannot be parsed
    console.print(f"[dim]using config: {path}[/dim]")


if __name__ == "__main__":
    sys.exit(main())
