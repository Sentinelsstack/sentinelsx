"""Configuration CLI command (``sentinelsx config``).

Inspects the layered configuration (defaults -> installed file -> user file ->
project file -> environment -> ``--config``), validates it against the schema
and shows which layer supplied which key.
"""

from __future__ import annotations

from ...core.config import Config
from .._console import console, error, print_json, print_table

ACTIONS = ("show", "sources", "check", "path")


def add_parser(subparsers) -> None:
    """Register the ``config`` subcommand."""
    parser = subparsers.add_parser(
        "config",
        help="show, validate and trace the layered configuration",
        description=(
            "Settings are merged from: built-in defaults, the installed "
            "config/settings.yaml, the user settings file, a project "
            "sentinelsx.yaml in the current directory, SENTINELSX__a__b "
            "environment overrides and an explicit --config PATH (highest)."
        ),
    )
    parser.add_argument(
        "action",
        nargs="?",
        default="show",
        choices=ACTIONS,
        help="show (merged values), sources (layer provenance), "
        "check (schema validation), path (files that would be read)",
    )
    parser.add_argument(
        "--key",
        metavar="DOTTED.KEY",
        help="print only this setting (show) - exits 1 when it is unset",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the config command. Returns exit code."""
    cfg = Config()
    action = getattr(args, "action", "show") or "show"

    if action == "path":
        payload = {
            "config_dir": str(cfg.config_dir),
            "settings_path": str(cfg.settings_path),
            "layers": [
                {"layer": s["layer"], "path": s["path"], "found": s["found"]}
                for s in cfg.sources
            ],
        }
        if getattr(args, "json", False):
            print_json(payload)
            return 0
        print_table(
            ["Layer", "Path", "Used"],
            [
                (s["layer"], s["path"] or "-", "yes" if s["found"] else "no")
                for s in cfg.sources
            ],
            title="Configuration layers (lowest first)",
        )
        return 0

    if action == "sources":
        if getattr(args, "json", False):
            print_json(cfg.sources)
            return 0
        print_table(
            ["Layer", "Path", "Keys"],
            [
                (s["layer"], s["path"] or "-", s["keys"])
                for s in cfg.sources
            ],
            title="Configuration provenance (lowest first)",
        )
        return 0

    if action == "check":
        problems = cfg.validate()
        errors = [p for p in problems if p.startswith("error:")]
        warnings = [p for p in problems if p.startswith("warning:")]
        if getattr(args, "json", False):
            print_json(
                {
                    "ok": not errors,
                    "errors": errors,
                    "warnings": warnings,
                    "sources": cfg.sources,
                }
            )
            return 1 if errors else 0
        if not problems:
            console.print("[green]OK:[/green] configuration is valid")
            return 0
        for problem in problems:
            if problem.startswith("error:"):
                error(problem[6:].strip())
            else:
                console.print(f"[yellow]warning:[/yellow] {problem[9:].strip()}")
        return 1 if errors else 0

    # -- show -----------------------------------------------------------------
    if getattr(args, "key", None):
        value = cfg.get(args.key, None)
        if value is None:
            error(f"setting not found: {args.key}")
            return 1
        if getattr(args, "json", False):
            print_json({args.key: value})
        else:
            console.print(f"{args.key} = {value}")
        return 0

    if getattr(args, "json", False):
        print_json(
            {
                "settings": cfg.as_dict(),
                "sources": cfg.sources,
                "load_errors": cfg.load_errors,
            }
        )
        return 0

    print_table(
        ["Setting", "Value"],
        [(key, value) for key, value in sorted(cfg.flat().items())],
        title="Effective configuration",
    )
    if cfg.load_errors:
        for message in cfg.load_errors:
            console.print(f"[yellow]warning:[/yellow] {message}")
    console.print(
        "[dim]tip: `config sources` shows the layers, `config check` validates[/dim]"
    )
    return 0


__all__ = ["ACTIONS", "add_parser", "run"]
