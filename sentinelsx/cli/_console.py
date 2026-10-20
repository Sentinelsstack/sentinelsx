"""Shared rich console helpers for the SentinelsX CLI."""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from typing import Any

from rich.console import Console, Group
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table

#: Shared console used by every command (honours the global --verbose flag).
console = Console()

#: Product banner rendered on the main CLI.
BANNER = r"""
[bold magenta]  ____    _        _   _   _  ___ __  __[/bold magenta]
[bold magenta] / ___|  / \   ___| \ | | | \| |\ \/ /[/bold magenta]
[bold magenta] \___ \ / _ \ / __|  \| | | .` | \  / [/bold magenta]
[bold magenta]  ___) / ___ \ (__| |\  | | |\  | /  \ [/bold magenta]
[bold magenta] |____/_/   \_\___|_| \_| |_| \_|/_/\_\[/bold magenta]
[bold cyan]   Sentinel Security Toolkit[/bold cyan]
"""


def set_verbose(verbose: bool) -> None:
    """Toggle verbose rendering on the shared console."""
    if verbose:
        console.print("[dim]verbose mode enabled[/dim]")


def show_banner() -> None:
    """Print the product banner inside a panel."""
    console.print(
        Panel(
            Group(
                "[bold magenta]SentinelsX[/bold magenta] - comprehensive, secure "
                "penetration-testing framework",
                "[dim]reconnaissance / scanning / exploitation / transformation / defensive[/dim]",
            ),
            title="[bold yellow]SentinelsX[/bold yellow]",
            border_style="magenta",
            expand=False,
        )
    )


def section(title: str) -> None:
    """Print a section header line."""
    console.print(f"\n[bold yellow]== {title} ==[/bold yellow]")


def status(message: str):
    """Context manager for a transient spinner while work runs."""
    from rich.status import Status

    return Status(message, console=console)


@contextmanager
def progress(total: int, description: str) -> Iterator[Progress]:
    """Context manager for a live progress bar (e.g. during a scan)."""
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}[/bold cyan]"),
        BarColumn(bar_width=40),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
    ) as bar:
        bar.add_task(description, total=total)
        yield bar


def error(message: str) -> None:
    """Print a red error line."""
    console.print(f"[bold red]Error:[/bold red] {message}")


def success(message: str) -> None:
    """Print a green success line."""
    console.print(f"[bold green]OK:[/bold green] {message}")


def warn(message: str) -> None:
    """Print a yellow warning line."""
    console.print(f"[yellow]Warning:[/yellow] {message}")


def print_dict(data: dict, title: str = "") -> None:
    """Render a flat dict as a two-column table."""
    table = Table(title=title, show_header=False, pad_edge=False)
    table.add_column("Key", style="cyan")
    table.add_column("Value")
    for key, value in data.items():
        if isinstance(value, (list, dict)):
            value = json.dumps(value, default=str)[:200]
        table.add_row(str(key), str(value))
    console.print(table)


def print_table(
    columns: Iterable[str],
    rows: Iterable[Iterable[Any]],
    title: str = "",
) -> None:
    """Render an arbitrary table from column names and rows."""
    table = Table(title=title)
    for column in columns:
        table.add_column(str(column), overflow="fold")
    for row in rows:
        table.add_row(*[str(c) if c is not None else "" for c in row])
    console.print(table)


def print_json(data: Any) -> None:
    """Render data as pretty JSON."""
    console.print_json(json.dumps(data, indent=2, default=str))
