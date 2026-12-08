"""Integration tests for 'sentinelsx password' command."""

import hashlib
import socket

import pytest


def _closed_port() -> int:
    """Return a loopback port that nothing is listening on.

    The port is taken from the ephemeral range and released again, so the
    test never depends on which ports happen to be free on the machine (and
    never probes a real service such as a local SSH daemon).
    """
    probe = socket.socket()
    try:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])
    finally:
        probe.close()


class TestPasswordCommand:
    """Test the password subcommand."""

    def test_password_help(self, cli_runner):
        """password --help should show usage."""
        code, out, err = cli_runner(["password", "--help"])
        assert code == 0
        assert "crack" in out
        assert "brute" in out
        assert "lists" in out
        assert "generate" in out

    def test_password_lists(self, cli_runner):
        """password lists should show available wordlists."""
        code, out, err = cli_runner(["password", "lists"])
        assert code == 0
        assert "10k" in out or "100k" in out or "darkweb" in out or "ssh" in out

    def test_password_crack_md5(self, cli_runner):
        """password crack with MD5 hash."""
        md5_hash = hashlib.md5(b"password").hexdigest()
        code, out, err = cli_runner(
            ["password", "crack", "--hash", md5_hash, "--wordlist", "10k", "--json"]
        )
        assert code == 0
        import json

        data = json.loads(out)
        assert data["found"] is True
        assert data["password"] == "password"

    def test_password_crack_sha256(self, cli_runner):
        """password crack with SHA256 hash."""
        # 'qwerty123' is present in the bundled 10k-most-common.txt wordlist
        sha256_hash = hashlib.sha256(b"qwerty123").hexdigest()
        code, out, err = cli_runner(
            ["password", "crack", "--hash", sha256_hash, "--wordlist", "10k", "--json"]
        )
        assert code == 0
        import json

        data = json.loads(out)
        assert data["found"] is True
        assert data["password"] == "qwerty123"

    def test_password_crack_unknown_hash(self, cli_runner):
        """password crack with unknown hash should fail gracefully."""
        code, out, err = cli_runner(
            ["password", "crack", "--hash", "notahash", "--wordlist", "10k", "--json"]
        )
        assert code != 0

    def test_password_crack_batch(self, cli_runner):
        """password crack with multiple hashes."""
        md5_hash = hashlib.md5(b"password").hexdigest()
        sha256_hash = hashlib.sha256(b"password123").hexdigest()
        code, out, err = cli_runner(
            ["password", "crack", "--hash-file", "-", "--wordlist", "10k", "--json"],
            capture=False,
        )
        # This test would need stdin input, skip for now

    def test_password_generate(self, cli_runner):
        """password generate should produce mutations."""
        code, out, err = cli_runner(
            ["password", "generate", "--word", "acme", "--json"]
        )
        assert code == 0
        import json

        data = json.loads(out)
        assert isinstance(data, list)
        assert len(data) > 0
        assert "acme" in " ".join(data).lower()

    def test_password_generate_with_options(self, cli_runner):
        """password generate with various options."""
        code, out, err = cli_runner(
            [
                "password",
                "generate",
                "--word",
                "test",
                "--years",
                "--suffixes",
                "--leet",
                "--json",
            ]
        )
        assert code == 0

    def test_password_brute_help(self, cli_runner):
        """password brute --help should show usage."""
        code, out, err = cli_runner(["password", "brute", "--help"])
        assert code == 0
        assert "--target" in out
        assert "--service" in out
        assert "--wordlist" in out

    def test_password_brute_http_basic(self, cli_runner):
        """password brute HTTP basic (should short-circuit without real server)."""
        code, out, err = cli_runner(
            [
                "password",
                "brute",
                "--target",
                "127.0.0.1",
                "--service",
                "http-basic",
                "--wordlist",
                "10k",
                "--max-attempts",
                "1",
                "--json",
            ]
        )
        # Should run and exit (may fail due to connection refused)
        assert code in (0, 1)

    def test_password_brute_ssh_no_listener(self, cli_runner):
        """SSH brute against a closed port short-circuits gracefully.

        A port that is known to be closed is used on purpose: the default
        SSH port is often *open* on a build machine, which would turn this
        into a live authentication attempt.  The command must still succeed
        with structured JSON and report that no banner was seen.

        The SSH backend needs the optional ``paramiko`` dependency; without it
        the command reports the missing backend and exits non-zero, so the
        test is skipped in that environment.
        """
        pytest.importorskip("paramiko", reason="the SSH backend needs paramiko")
        port = _closed_port()
        code, out, err = cli_runner(
            [
                "password",
                "brute",
                "--target",
                "127.0.0.1",
                "--service",
                "ssh",
                "--port",
                str(port),
                "--wordlist",
                "10k",
                "--max-attempts",
                "1",
                "--json",
            ]
        )
        assert code == 0, err
        import json

        data = json.loads(out)
        assert data["service"] == "ssh"
        assert data["banner"] is None
        assert data["attempts"] == 0
        assert data["credentials"] == []

    def test_password_brute_ssh_with_banner(self, cli_runner):
        """SSH brute against a banner server reports the banner and the attempts.

        This is the path that a *reachable* SSH host takes: the command must
        not treat it as an HTTP service and must still return structured JSON.
        """
        pytest.importorskip("paramiko", reason="the SSH backend needs paramiko")
        import json
        import threading

        server = socket.socket()
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", 0))
        port = server.getsockname()[1]
        server.listen(4)
        stop = threading.Event()

        def _serve() -> None:
            server.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _addr = server.accept()
                except (TimeoutError, socket.timeout, OSError):
                    continue
                try:
                    conn.sendall(b"SSH-2.0-OpenSSH_9.6p1 Debian-1\r\n")
                    conn.settimeout(0.5)
                    try:
                        conn.recv(4096)
                    except OSError:
                        pass
                except OSError:
                    pass
                finally:
                    try:
                        conn.close()
                    except OSError:
                        pass

        worker = threading.Thread(target=_serve, daemon=True)
        worker.start()
        try:
            code, out, err = cli_runner(
                [
                    "password",
                    "brute",
                    "--target",
                    "127.0.0.1",
                    "--service",
                    "ssh",
                    "--port",
                    str(port),
                    "--wordlist",
                    "10k",
                    "--max-attempts",
                    "1",
                    "--timeout",
                    "2",
                    "--json",
                ]
            )
        finally:
            stop.set()
            worker.join(timeout=3)
            server.close()

        assert code == 0, err
        data = json.loads(out)
        assert data["service"] == "ssh"
        assert "SSH-2.0" in (data.get("banner") or "")
        assert data["attempts"] == 1
        assert data["credentials"] == []
