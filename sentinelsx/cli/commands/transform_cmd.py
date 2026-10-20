"""Data transformation CLI command (``sentinelsx transform``)."""

from __future__ import annotations

from ...modules.data_ops import DataTransformer
from .._console import console, error, print_json, print_table


def add_parser(subparsers) -> None:
    """Register the ``transform`` subcommand."""
    parser = subparsers.add_parser(
        "transform",
        help="transform data through encoding/hash recipes (CyberChef-like)",
    )
    parser.add_argument(
        "input", nargs="?", default="", help="input text (or --input-file)"
    )
    parser.add_argument("--input-file", metavar="PATH", help="read input from a file")
    parser.add_argument(
        "--recipe",
        metavar="OPS",
        help="comma-separated operation names, e.g. from_base64,to_hex",
    )
    parser.add_argument(
        "--recipe-file", metavar="PATH", help="load a saved recipe JSON file"
    )
    parser.add_argument("--list", action="store_true", help="list available operations")
    parser.add_argument("--json", action="store_true", help="print raw JSON output")
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the transform command. Returns exit code."""
    if args.list:
        _list_operations()
        return 0

    data = args.input
    if args.input_file:
        from pathlib import Path

        data = Path(args.input_file).read_bytes()

    if not data:
        error("input data is required (provide as argument or --input-file)")
        return 1

    transformer = DataTransformer()
    try:
        if args.recipe_file:
            from ...modules.data_ops import Recipe

            recipe = Recipe.load(args.recipe_file)
            result = recipe.apply_text(data)
        elif args.recipe:
            result = transformer.apply_recipe(args.recipe.split(","), data)
        else:
            result = transformer.apply_recipe([], data)
    except Exception as exc:  # noqa: BLE001 - surface recipe errors
        error(str(exc))
        return 1

    if args.json:
        print_json({"result": result})
    else:
        console.print(result)
    return 0


def _list_operations() -> None:
    from ...modules.data_ops import list_operations

    ops = list_operations()
    print_table(
        ["Operation", "Description"],
        [(o["name"], o["description"]) for o in ops],
        title="Available operations",
    )
