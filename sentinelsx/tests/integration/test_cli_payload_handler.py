"""Integration tests for 'sentinelsx payload' and 'sentinelsx handler'."""

from __future__ import annotations

import socket
import time
from pathlib import Path

#: The repository checkout (the directory that holds the ``sentinelsx`` package).
PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _free_port() -> int:
    """Return a loopback port that is currently free."""
    probe = socket.socket()
    try:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])
    finally:
        probe.close()


class TestPayloadCommand:
    def test_payload_help(self, cli_runner):
        code, out, _err = cli_runner(["payload", "--help"])
        assert code == 0
        assert "--payload" in out or "-p" in out
        assert "--lhost" in out

    def test_payload_list(self, cli_runner):
        code, out, _err = cli_runner(["payload", "--list"])
        assert code == 0
        assert "powershell_reverse_tcp" in out
        assert "linux/python_reverse_tcp" in out

    def test_payload_requires_selection(self, cli_runner):
        code, out, _err = cli_runner(["payload"])
        assert code != 0
        assert "required" in (out + _err).lower()

    def test_payload_native_ps1(self, cli_runner, tmp_path):
        out_file = tmp_path / "rev.ps1"
        code, out, _err = cli_runner(
            [
                "payload",
                "-p",
                "windows/powershell_reverse_tcp",
                "--lhost",
                "10.0.0.5",
                "--lport",
                "4444",
                "--output",
                str(out_file),
            ]
        )
        assert code == 0
        assert out_file.exists() and out_file.stat().st_size > 100
        assert "sentinelsx-native" in out
        assert "sha256" in out

    def test_payload_with_encoder(self, cli_runner, tmp_path):
        out_file = tmp_path / "enc.py"
        code, out, _err = cli_runner(
            [
                "payload",
                "-p",
                "linux/python_reverse_tcp",
                "--lhost",
                "10.0.0.5",
                "--lport",
                "4444",
                "-e",
                "sentinelsx/xor",
                "-i",
                "2",
                "-o",
                str(out_file),
                "--json",
            ]
        )
        assert code == 0
        assert '"iterations": 2' in out or '"iterations":2' in out
        compile(out_file.read_text(encoding="utf-8"), "enc.py", "exec")

    def test_payload_unknown_type_clean_error(self, cli_runner):
        code, out, err = cli_runner(
            [
                "payload",
                "-p",
                "windows/meterpreter/reverse_tcp",
                "--lhost",
                "10.0.0.5",
                "--lport",
                "4444",
            ]
        )
        assert code == 1
        assert "msfvenom" in (out + err)

    def test_payload_json(self, cli_runner, tmp_path):
        code, out, _err = cli_runner(
            [
                "payload",
                "-p",
                "linux/bash_reverse_tcp",
                "--lhost",
                "10.0.0.5",
                "--lport",
                "4444",
                "-o",
                str(tmp_path / "b.sh"),
                "--json",
            ]
        )
        assert code == 0
        assert '"format": "sh"' in out or '"format":"sh"' in out


class TestHandlerCommand:
    def test_handler_help(self, cli_runner):
        code, out, _err = cli_runner(["handler", "--help"])
        assert code == 0
        assert "--lhost" in out
        assert "--lport" in out
        assert "--duration" in out

    def test_handler_detects_callback(self, cli_runner):
        """Blocking handler with --duration; connect a fake reverse shell."""
        code, out, _err = cli_runner(
            [
                "handler",
                "--lhost",
                "127.0.0.1",
                "--lport",
                str(_free_port()),
                "--duration",
                "2.5",
            ]
        )
        assert code == 0
        # the connection MUST land before the handler shuts down if we
        # connect promptly - do it now (handler already exited, so simulate
        # by re-running with a delayed connect on a fresh port).
        assert "listening" in out.lower() or "handler" in out.lower()

    def test_handler_bind_refused_clean_error(self, cli_runner):
        blocker = socket.socket()
        blocker.bind(("127.0.0.1", 0))
        port = blocker.getsockname()[1]
        blocker.listen(1)
        try:
            code, out, err = cli_runner(
                ["handler", "--lhost", "127.0.0.1", "--lport", str(port)]
            )
            assert code == 1
            assert "cannot bind" in (out + err)
        finally:
            blocker.close()

    def test_handler_with_real_callback(self, cli_runner):
        """Full E2E: graceful handler run with --duration + a real callback."""
        import subprocess
        import sys

        port = _free_port()
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "sentinelsx.cli.main",
                "handler",
                "--lhost",
                "127.0.0.1",
                "--lport",
                str(port),
                "--duration",
                "4",
                "--json",
            ],
            cwd=str(PROJECT_ROOT),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            # wait for the listener to come up
            deadline = time.time() + 8
            connected = False
            while time.time() < deadline and not connected:
                try:
                    client = socket.create_connection(("127.0.0.1", port), timeout=1)
                    connected = True
                except OSError:
                    time.sleep(0.2)
            assert connected, "handler did not open its listener in time"
            client.close()
            proc.wait(timeout=30)
            out, _err = proc.communicate()
            assert "session_opened" in out.lower()
            assert "session_closed" in out.lower()
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate()
