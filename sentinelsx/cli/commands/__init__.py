"""CLI subcommand registry.

Each module in this package exposes ``add_parser(subparsers)`` (registering an
``argparse`` subparser) and ``run(args)`` (executing the command). Order in
:data:`COMMANDS` determines the help listing.
"""

from __future__ import annotations

from . import (
    admin_cmd,
    auth_cmd,
    ci_cmd,
    config_cmd,
    defensive_cmd,
    diff_cmd,
    exploit_cmd,
    findings_cmd,
    handler_cmd,
    notify_cmd,
    password_cmd,
    payload_cmd,
    plugins_cmd,
    recon_cmd,
    repl_cmd,
    report_cmd,
    runs_cmd,
    scan_cmd,
    schedule_cmd,
    scope_cmd,
    targets_cmd,
    topology_cmd,
    transform_cmd,
    web_cmd,
    webapp_cmd,
    workflow_cmd,
)

#: name -> command module (must expose add_parser/run).
COMMANDS = {
    "auth": auth_cmd,
    "recon": recon_cmd,
    "scan": scan_cmd,
    "webapp": webapp_cmd,
    "exploit": exploit_cmd,
    "payload": payload_cmd,
    "handler": handler_cmd,
    "password": password_cmd,
    "transform": transform_cmd,
    "defensive": defensive_cmd,
    "report": report_cmd,
    "findings": findings_cmd,
    "runs": runs_cmd,
    "workflow": workflow_cmd,
    "schedule": schedule_cmd,
    "targets": targets_cmd,
    "notify": notify_cmd,
    "diff": diff_cmd,
    "ci": ci_cmd,
    "config": config_cmd,
    "scope": scope_cmd,
    "admin": admin_cmd,
    "web": web_cmd,
    "plugins": plugins_cmd,
    "topology": topology_cmd,
    "repl": repl_cmd,
}


def add_subparsers(subparsers) -> None:
    """Register every command's subparser."""
    for module in COMMANDS.values():
        module.add_parser(subparsers)


__all__ = ["COMMANDS", "add_subparsers"]
