"""Integration tests for CLI main entry and global options."""


class TestCLIMain:
    """Test the main CLI entry point."""

    def test_help_shows_usage(self, cli_runner):
        """--help should show usage and exit 0."""
        code, out, err = cli_runner(["--help"])
        assert code == 0
        assert "SentinelsX" in out
        assert "recon" in out
        assert "scan" in out
        assert "exploit" in out
        assert "password" in out
        assert "transform" in out
        assert "defensive" in out
        assert "report" in out
        assert "admin" in out

    def test_version_shows_version(self, cli_runner):
        """--version should show version and exit 0."""
        code, out, err = cli_runner(["--version"])
        assert code == 0
        assert "0.1.0" in out

    def test_no_args_shows_help(self, cli_runner):
        """No arguments should show help and exit 0 (argparse behavior)."""
        code, out, err = cli_runner([])
        assert code == 0  # argparse prints help and exits 0
        assert "usage:" in out.lower()

    def test_unknown_command_shows_error(self, cli_runner):
        """Unknown command should show error."""
        code, out, err = cli_runner(["unknowncmd"])
        assert code != 0
        assert "unknowncmd" in err or "invalid choice" in err

    def test_verbose_flag(self, cli_runner):
        """--verbose should be accepted."""
        code, out, err = cli_runner(["--verbose", "--help"])
        assert code == 0


class TestGlobalOptions:
    """Test global CLI options."""

    def test_config_option_accepted(self, cli_runner, temp_dir):
        """--config should accept a path."""
        config_file = temp_dir / "custom.yaml"
        config_file.write_text("scan:\n  default_ports: '80,443'\n")
        code, out, err = cli_runner(["--config", str(config_file), "--help"])
        assert code == 0

    def test_vault_password_option_accepted(self, cli_runner):
        """--vault-password should be accepted."""
        code, out, err = cli_runner(["--vault-password", "testpass", "--help"])
        assert code == 0
