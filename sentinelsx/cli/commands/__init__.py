"""CLI subcommand registry.

Each module in this package exposes ``add_parser(subparsers)`` (registering an
``argparse`` subparser) and ``run(args)`` (executing the command). Order in
:data:`COMMANDS` determines the help listing.
"""

from __future__ import annotations

from . import (
    admin_cmd,
    defensive_cmd,
    exploit_cmd,
    password_cmd,
    recon_cmd,
    report_cmd,
    scan_cmd,
    transform_cmd,
)

#: name -> command module (must expose add_parser/run).
COMMANDS = {
    "recon": recon_cmd,
    "scan": scan_cmd,
    "exploit": exploit_cmd,
    "password": password_cmd,
    "transform": transform_cmd,
    "defensive": defensive_cmd,
    "report": report_cmd,
    "admin": admin_cmd,
}


def add_subparsers(subparsers) -> None:
    """Register every command's subparser."""
    for name, module in COMMANDS.items():
        module.add_parser(subparsers)


__all__ = ["COMMANDS", "add_subparsers"]