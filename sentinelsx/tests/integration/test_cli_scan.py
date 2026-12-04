"""Integration tests for 'sentinelsx scan' command."""


class TestScanCommand:
    """Test the scan subcommand."""

    def test_scan_help(self, cli_runner):
        """scan --help should show usage."""
        code, out, err = cli_runner(["scan", "--help"])
        assert code == 0
        assert "network scan" in out.lower()
        assert "--target" in out
        assert "--ports" in out
        assert "--scan-type" in out
        assert "--version-detect" in out

    def test_scan_requires_target(self, cli_runner):
        """scan without target should error."""
        code, out, err = cli_runner(["scan"])
        assert code != 0
        assert "target" in err.lower() or "required" in err.lower()

    def test_scan_default_ports(self, cli_runner):
        """scan with default ports should be accepted."""
        code, out, err = cli_runner(["scan", "--target", "127.0.0.1", "--json"])
        # May fail due to network, but args should be parsed
        assert code in (0, 1)

    def test_scan_custom_ports(self, cli_runner):
        """scan with custom port range."""
        code, out, err = cli_runner(
            ["scan", "--target", "127.0.0.1", "--ports", "22,80,443", "--json"]
        )
        assert code in (0, 1)

    def test_scan_types(self, cli_runner):
        """Different scan types should be accepted.

        A small explicit port set is used: the default range is 1-1000 and
        scanning it four times against loopback dominated the runtime of the
        whole suite without exercising anything the assertion checks.
        """
        for scan_type in ["connect", "syn", "ack", "udp"]:
            code, out, err = cli_runner(
                [
                    "scan",
                    "--target",
                    "127.0.0.1",
                    "--ports",
                    "22,80",
                    "--scan-type",
                    scan_type,
                    "--json",
                ]
            )
            assert code in (0, 1)

    def test_scan_version_detect(self, cli_runner):
        """--version-detect flag should be accepted."""
        code, out, err = cli_runner(
            [
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "22,80",
                "--version-detect",
                "--json",
            ]
        )
        assert code in (0, 1)

    def test_scan_os_fingerprint(self, cli_runner):
        """--os-fingerprint flag should be accepted."""
        code, out, err = cli_runner(
            [
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "22,80",
                "--os-fingerprint",
                "--json",
            ]
        )
        assert code in (0, 1)

    def test_scan_json_output(self, cli_runner):
        """--json should produce JSON output."""
        code, out, err = cli_runner(
            ["scan", "--target", "127.0.0.1", "--ports", "80", "--json"]
        )
        assert code in (0, 1)
        if code == 0 and out.strip():
            import json

            data = json.loads(out)
            assert "target" in data
            assert "scan_type" in data
