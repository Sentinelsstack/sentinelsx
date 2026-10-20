"""Interactive REPL command (``sentinelsx repl``, Phase 5).

A lightweight interactive shell over the existing CLI: every line is parsed
exactly like a command line and executed through the normal
:func:`sentinelsx.cli.main.main` pipeline, so all commands, flags, scope
checks and exit codes behave identically inside and outside the REPL.

Built-ins (not delegated to argparse):

* ``exit`` / ``quit`` / ``q`` - leave the REPL;
* ``help`` / ``?`` - top-level help;
* ``!cmd`` - run a raw console command (``!dir``);
* blank lines and ``#``-comments are ignored.

Per-line errors never kill the session; the exit code of the last command is
returned when the session ends. Non-interactive usage (piped stdin, or the
``--run`` flag - one or more ``-e`` lines) is fully supported for testing.
"""

from __future__ import annotations

import shlex
import subprocess
import sys

from .._console import console

_EXIT_WORDS = {"exit", "quit", "q", "bye"}
_HELP_WORDS = {"help", "?"}


def _cli_main(argv: list[str]) -> int:
    """Delegate to the CLI pipeline (lazy import: main imports this package)."""
    from ..main import main

    return main(argv)


def add_parser(subparsers) -> None:
    """Register the ``repl`` subcommand."""
    parser = subparsers.add_parser(
        "repl",
        help="interactive console: same commands, one persistent session",
        description=(
            "Start an interactive shell over the SentinelsX CLI. Type any "
            "command exactly as on the command line (e.g. 'scan --target "
            "127.0.0.1'). Built-ins: exit/quit, help, '!cmd' for raw shell. "
            "Lines from stdin are executed non-interactively when piped."
        ),
    )
    parser.add_argument(
        "-e",
        "--eval",
        action="append",
        default=[],
        metavar="COMMAND",
        help="execute one command line and exit (repeatable)",
    )
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the repl command. Returns exit code."""
    command_lines = list(getattr(args, "eval", None) or [])
    interactive = not command_lines and sys.stdin.isatty()
    return run_repl(command_lines=command_lines, interactive=interactive)


def run_repl(
    command_lines: list[str] | None = None,
    interactive: bool = False,
) -> int:
    """Run a REPL session.

    Args:
        command_lines: Pre-fed command lines (``-e``); when omitting them and
            ``interactive`` is false, lines are read from ``sys.stdin`` (EOF
            ends the session).
        interactive: Show the prompt/banner and read ``input()`` lines.

    Returns:
        The exit code of the last executed command (0 when none ran).
    """
    last_code = 0
    if interactive:
        from ..main import show_banner

        show_banner()
        console.print("[dim]type 'help' for commands, 'exit' to leave[/dim]")
        while True:
            line = _read_interactive()
            if line is None:  # EOF
                break
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            code, stop = _execute_line(line, interactive=True)
            last_code = code
            if stop:
                break
        return last_code

    lines = iter(command_lines if command_lines is not None else _stdin_lines())
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        code, stop = _execute_line(line, interactive=False)
        last_code = code
        if stop:
            break
    return last_code


def _stdin_lines():
    """Yield lines from stdin until EOF (never raises)."""
    try:
        for line in sys.stdin:
            yield line
    except OSError:
        return


def _read_interactive() -> str | None:
    """Prompt one line; ``None`` on EOF, empty string on Ctrl+C."""
    try:
        return input("sx> ")
    except EOFError:
        return None
    except KeyboardInterrupt:
        console.print("")
        return ""


def _execute_line(line: str, interactive: bool) -> tuple[int, bool]:
    """Run one REPL line. Returns ``(exit_code, session_should_stop)``."""
    if line.startswith("!"):
        return _shell_escape(line[1:].strip()), False
    if line.lower() in _EXIT_WORDS:
        if interactive:
            console.print("[dim]bye[/dim]")
        return 0, True
    if line.lower() in _HELP_WORDS:
        from ..main import build_parser

        build_parser().print_help()
        return 0, False
    try:
        argv = shlex.split(line)
    except ValueError as exc:
        console.print(f"[red]parse error:[/red] {exc}")
        return 1, False
    if not argv:
        return 0, False
    try:
        return _cli_main(argv), False
    except SystemExit as exc:  # argparse exits on bad usage / --version
        return int(exc.code or 0), False
    except Exception as exc:  # noqa: BLE001 - never kill the session
        console.print(f"[red]error:[/red] {exc}")
        return 1, False


def _shell_escape(command: str) -> int:
    """Run a raw command through the platform shell."""
    if not command:
        return 0
    try:
        return subprocess.call(command, shell=True) or 0
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # noqa: BLE001
        console.print(f"[red]error:[/red] {exc}")
        return 1


__all__ = ["add_parser", "run", "run_repl"]


if __name__ == "__main__":  # pragma: no cover
    sys.exit(run_repl(interactive=True))
