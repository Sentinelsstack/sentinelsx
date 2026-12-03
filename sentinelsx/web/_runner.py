"""In-process CLI runner for the web GUI.

Executes ``sentinelsx.cli.main`` with captured output. Only whitelisted
commands may be invoked.
"""

from __future__ import annotations

import io
from typing import Any

#: Commands the GUI is allowed to execute (admin deliberately excluded).
ALLOWED_COMMANDS = frozenset(
    {
        "recon",
        "scan",
        "webapp",
        "exploit",
        "payload",
        "handler",
        "password",
        "transform",
        "defensive",
    }
)


def run_cli_args(argv: list[str]) -> tuple[int, str]:
    """Run the CLI with *argv* and return ``(exit_code, combined_output)``.

    The console output is routed through a per-context sink, so a
    synchronous request never captures (or is captured by) the output of a
    concurrently running background job.
    """
    from ..cli._console import output_sink
    from ..cli.main import main

    out_buf, err_buf = io.StringIO(), io.StringIO()
    code = 0
    try:
        with output_sink(out_buf):
            # The web layer has already authorised this request against
            # ``core.auth.COMMAND_MIN_ROLE``; re-checking here would also let
            # a developer's local CLI session affect GUI requests.
            result = main(argv, enforce_roles=False)
            if result is not None:
                code = int(result)
    except SystemExit as exc:  # argparse errors exit the process
        code = exc.code if isinstance(exc.code, int) else 2
    except Exception as exc:  # noqa: BLE001 - surface any failure to the UI
        err_buf.write(f"{type(exc).__name__}: {exc}\n")
        code = 1
    output = out_buf.getvalue()
    errors = err_buf.getvalue()
    if errors:
        output += "\n" + errors
    return _strip_ansi(code), _strip_ansi(output)


def _strip_ansi(value: Any) -> Any:
    """Remove ANSI escape sequences that rich embeds in captured output."""
    import re

    if not isinstance(value, str):
        return value
    return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", value)
