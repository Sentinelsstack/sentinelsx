"""Tests for per-context output routing (no cross-job output mixing)."""

from __future__ import annotations

import io
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinelsx.cli import _console  # noqa: E402
from sentinelsx.web import _runner  # noqa: E402


def test_console_writes_to_the_installed_sink():
    buf = io.StringIO()
    with _console.output_sink(buf):
        _console.console.print("hello sink")
    assert "hello sink" in buf.getvalue()


def test_console_returns_to_the_default_after_the_context():
    buf = io.StringIO()
    with _console.output_sink(buf):
        _console.console.print("captured")
    # outside the context the console writes to stdout again (no exception)
    _console.console.print("")


def test_sink_is_context_local_not_process_global():
    """Two threads must not see each other's sink."""
    a, b = io.StringIO(), io.StringIO()
    start = threading.Barrier(2)
    errors: list[Exception] = []

    def worker(sink: io.StringIO, marker: str) -> None:
        try:
            with _console.output_sink(sink):
                start.wait(timeout=5)
                for _ in range(20):
                    _console.console.print(marker)
                    time.sleep(0.001)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)

    ta = threading.Thread(target=worker, args=(a, "AAA"))
    tb = threading.Thread(target=worker, args=(b, "BBB"))
    ta.start()
    tb.start()
    ta.join(timeout=10)
    tb.join(timeout=10)

    assert not errors
    assert "AAA" in a.getvalue() and "BBB" not in a.getvalue()
    assert "BBB" in b.getvalue() and "AAA" not in b.getvalue()


def test_run_cli_args_captures_output_without_touching_stdout(capsys):
    code, out = _runner.run_cli_args(["transform", "SGVsbG8=", "--recipe", "from_base64"])
    captured = capsys.readouterr()
    assert code == 0
    assert "SGVsbG8=" in out or "Hello" in out
    # nothing leaked to the real stdout
    assert "from_base64" not in captured.out


def test_run_cli_args_reports_errors():
    code, out = _runner.run_cli_args(["--definitely-not-a-command"])
    assert code != 0
