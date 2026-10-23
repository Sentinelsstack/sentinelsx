"""Workflow CLI command (``sentinelsx workflow``).

Exposes the workflow engine that previously existed only as an importable
module: list/validate/show profiles and execute one with an optional target
override and finding persistence.
"""

from __future__ import annotations

from pathlib import Path

from .._console import console, error, print_json, print_table, section, success, warn


def add_parser(subparsers) -> None:
    """Register the ``workflow`` subcommand."""
    parser = subparsers.add_parser(
        "workflow",
        help="list, validate or run multi-step workflow profiles",
        description=(
            "Run a YAML workflow (recon -> scan -> webapp -> defensive -> "
            "report). Profiles live in data/profiles; --file runs any local "
            "YAML document. Target-taking steps are scope-checkable and the "
            "run is recorded in the run ledger."
        ),
    )
    action = parser.add_subparsers(dest="action", required=True, metavar="ACTION")

    listing = action.add_parser("list", help="list available workflow profiles")
    listing.add_argument("--json", action="store_true")
    listing.set_defaults(func=run, workflow_action="list")

    show = action.add_parser("show", help="print a workflow as YAML")
    _source_args(show)
    show.add_argument("--json", action="store_true")
    show.set_defaults(func=run, workflow_action="show")

    validate = action.add_parser("validate", help="validate a workflow without running it")
    _source_args(validate)
    validate.add_argument("--json", action="store_true")
    validate.set_defaults(func=run, workflow_action="validate")

    execute = action.add_parser("run", help="execute a workflow")
    _source_args(execute)
    execute.add_argument(
        "--target",
        help="override the target of every target-taking step (useful for schedules)",
    )
    execute.add_argument(
        "--persist",
        action="store_true",
        help="save each step's findings to the findings table",
    )
    execute.add_argument(
        "--scope",
        metavar="PATH",
        help="engagement scope YAML; every target step must be authorised",
    )
    execute.add_argument("--json", action="store_true")
    execute.set_defaults(func=run, workflow_action="run")


def _source_args(parser) -> None:
    source = parser.add_mutually_exclusive_group()
    source.add_argument(
        "--profile",
        metavar="NAME",
        default=None,
        help="profile under data/profiles (default: full-assessment)",
    )
    source.add_argument("--file", metavar="PATH", help="path to a workflow YAML file")


def run(args) -> int:
    """Dispatch the workflow action and return an exit code."""
    action = getattr(args, "workflow_action", None)
    if action == "list":
        return _list_profiles(args)
    try:
        workflow = _load(args)
    except (OSError, ValueError) as exc:
        error(str(exc))
        return 2
    if action == "show":
        return _show(workflow, args)
    if action == "validate":
        return _validate(workflow, args)
    if action == "run":
        return _run(workflow, args)
    error("unknown workflow action")
    return 2


def _load(args):
    from ...modules.automation import AutomationManager, Workflow

    if getattr(args, "file", None):
        path = Path(args.file)
        if not path.is_file():
            raise ValueError(f"workflow file not found: {path}")
        return Workflow.load(path)
    name = getattr(args, "profile", None) or "full-assessment"
    return AutomationManager().load_profile(name)


def _list_profiles(args) -> int:
    from ...modules.automation import list_profiles

    entries = list_profiles()
    if args.json:
        print_json({"workflows": entries})
        return 0
    section("Workflow profiles")
    print_table(
        ["name", "source", "steps", "valid", "details"],
        [
            (
                entry["name"],
                entry["source"],
                ", ".join(entry["steps"]) or "-",
                "yes" if entry["valid"] else "no",
                entry["error"] or entry["path"] or "-",
            )
            for entry in entries
        ],
    )
    console.print(
        "[dim]run: `sentinelsx workflow run --profile NAME --target HOST`[/dim]"
    )
    return 0


def _show(workflow, args) -> int:
    if args.json:
        print_json(workflow.to_dict())
        return 0
    console.print(workflow.to_yaml())
    return 0


def _validate(workflow, args) -> int:
    from ...modules.automation import validate_workflow

    errors = validate_workflow(workflow)
    payload = {
        "name": workflow.name,
        "valid": not errors,
        "steps": len(workflow.steps),
        "errors": errors,
    }
    if args.json:
        print_json(payload)
    elif errors:
        error(f"workflow {workflow.name!r} is invalid")
        for item in errors:
            console.print(f"  [red]x[/red] {item}")
    else:
        success(
            f"workflow {workflow.name!r} is valid "
            f"({len(workflow.steps)} step(s))"
        )
    return 0 if not errors else 2


def _run(workflow, args) -> int:
    from ...core.workflows import run_workflow
    from .._errors import exit_code_for

    actor = _actor()
    try:
        result = run_workflow(
            workflow,
            persist=True if getattr(args, "persist", False) else None,
            target=getattr(args, "target", None),
            scope=getattr(args, "scope", None),
            actor=actor,
            source="cli",
        )
    except ValueError as exc:
        error(str(exc))
        return 2
    except Exception as exc:  # noqa: BLE001 - surface runtime failures
        error(f"workflow failed: {exc}")
        return exit_code_for(exc)
    if args.json:
        print_json(result)
    else:
        success(
            f"workflow {result['name']!r} finished "
            f"(run #{result['run_id'] or '-'}, "
            f"{len(result['steps'])} step(s), "
            f"{result['findings_saved']} finding(s) saved)"
        )
        if result.get("errors"):
            warn("completed with non-fatal step errors:")
            for item in result["errors"]:
                console.print(f"  [yellow]![/yellow] {item}")
        if result.get("target"):
            console.print(f"[dim]target: {result['target']}[/dim]")
    return 0 if not result.get("errors") else 1


def _actor() -> str:
    import os

    return os.environ.get("USERNAME") or os.environ.get("USER") or "cli"
