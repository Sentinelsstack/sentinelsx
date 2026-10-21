"""Shared rich console helpers for the CLI.

Output routing uses a :class:`contextvars.ContextVar` sink instead of
``contextlib.redirect_stdout``: redirecting ``sys.stdout`` is *process
global*, so two concurrent jobs (the web console runs several) would write
into each other's buffers.  A context variable is per-thread/per-task, so
each job keeps its own output.
"""

from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar, Token
from typing import Any, Protocol, TextIO, cast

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


class OutputSink(Protocol):
    """Minimal file-like target for console output."""

    def write(self, text: str) -> int: ...

    def flush(self) -> None: ...


#: Per-context output sink (``None`` = the real stdout).
_output_sink: ContextVar[OutputSink | None] = ContextVar(
    "sentinelsx_output_sink", default=None
)

#: The console used when no sink is installed.
_default_console = Console()


class _ConsoleProxy:
    """A console that resolves its target per call.

    Behaves like a :class:`rich.console.Console` but writes to the sink
    installed for the current context (thread/task), so concurrent jobs never
    mix their output.
    """

    def __init__(self) -> None:
        self._sink_consoles: dict[int, tuple[OutputSink, Console]] = {}

    def _console(self) -> Console:
        sink = _output_sink.get()
        if sink is None:
            return _default_console
        key = id(sink)
        entry = self._sink_consoles.get(key)
        if entry is None or entry[0] is not sink:
            entry = (sink, Console(file=cast(TextIO, sink), no_color=True))
            self._sink_consoles[key] = entry
        return entry[1]

    def print(self, *args: Any, **kwargs: Any) -> None:
        """Print to the current context's sink."""
        self._console().print(*args, **kwargs)

    def print_json(self, *args: Any, **kwargs: Any) -> None:
        """Print JSON to the current context's sink."""
        self._console().print_json(*args, **kwargs)

    def __getattr__(self, name: str) -> Any:
        # Any other Console API (status, rule, ...) resolves per call too.
        return getattr(self._console(), name)


#: Shared console used by every command (honours the global --verbose flag).
console = _ConsoleProxy()


def set_output_sink(sink: OutputSink | None) -> Token:
    """Install *sink* as the output target for the current context.

    Returns the token needed by :func:`reset_output_sink`.
    """
    return _output_sink.set(sink)


def reset_output_sink(token: Token) -> None:
    """Restore the previous output sink."""
    _output_sink.reset(token)


@contextmanager
def output_sink(sink: OutputSink | None) -> Iterator[None]:
    """Context manager that routes console output into *sink*."""
    token = set_output_sink(sink)
    try:
        yield
    finally:
        reset_output_sink(token)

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

    return Status(message, console=console._console())


@contextmanager
def progress(total: int, description: str) -> Iterator[Progress]:
    """Context manager for a live progress bar (e.g. during a scan)."""
    with Progress(
        SpinnerColumn(),
        TextColumn("[bold cyan]{task.description}[/bold cyan]"),
        BarColumn(bar_width=40),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console._console(),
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
