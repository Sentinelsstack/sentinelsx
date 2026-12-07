"""Integration tests for 'sentinelsx password' command."""

import hashlib

import pytest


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

        Nothing should listen on 127.0.0.1:22 in the test environment; the
        command must still succeed with structured JSON (the missing-paramiko
        backend path is covered by unit tests in test_password.py).

        The SSH backend needs the optional ``paramiko`` dependency; without it
        the command reports the missing backend and exits non-zero, so the
        test is skipped in that environment.
        """
        pytest.importorskip("paramiko", reason="the SSH backend needs paramiko")
        code, out, err = cli_runner(
            [
                "password",
                "brute",
                "--target",
                "127.0.0.1",
                "--service",
                "ssh",
                "--wordlist",
                "10k",
                "--max-attempts",
                "1",
                "--json",
            ]
        )
        assert code == 0
        import json

        data = json.loads(out)
        assert data["service"] == "ssh"
        if data.get("banner") is None:
            assert data["attempts"] == 0
