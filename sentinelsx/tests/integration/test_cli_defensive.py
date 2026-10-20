"""Integration tests for 'sentinelsx defensive' command."""


class TestDefensiveCommand:
    """Test the defensive subcommand."""

    def test_defensive_help(self, cli_runner):
        """defensive --help should show usage."""
        code, out, err = cli_runner(["defensive", "--help"])
        assert code == 0
        assert "defensive" in out.lower()
        assert "--action" in out
        assert "assess" in out
        assert "harden" in out
        assert "analyze-log" in out
        assert "detect" in out

    def test_defensive_requires_action(self, cli_runner):
        """defensive without --action should error."""
        code, out, err = cli_runner(["defensive"])
        assert code != 0

    def test_defensive_assess_requires_scan(self, cli_runner):
        """defensive assess without --scan-result should error."""
        code, out, err = cli_runner(["defensive", "--action", "assess"])
        assert code != 0
        assert "scan-result" in out.lower()

    def test_defensive_harden_requires_scan(self, cli_runner):
        """defensive harden without --scan-result should error."""
        code, out, err = cli_runner(["defensive", "--action", "harden"])
        assert code != 0

    def test_defensive_analyze_log_requires_file(self, cli_runner):
        """defensive analyze-log without --log-file should error."""
        code, out, err = cli_runner(["defensive", "--action", "analyze-log"])
        assert code != 0

    def test_defensive_detect_requires_data(self, cli_runner):
        """defensive detect without --data should error."""
        code, out, err = cli_runner(["defensive", "--action", "detect"])
        assert code != 0

    def test_defensive_assess_with_scan(self, cli_runner, sample_scan_result):
        """defensive assess with scan result."""
        code, out, err = cli_runner(
            [
                "defensive",
                "--action",
                "assess",
                "--scan-result",
                str(sample_scan_result),
                "--json",
            ]
        )
        assert code == 0
        import json

        data = json.loads(out)
        assert "findings" in data
        assert "summary" in data
        assert data["summary"]["total"] >= 0

    def test_defensive_harden_with_scan(self, cli_runner, sample_scan_result):
        """defensive harden with scan result."""
        code, out, err = cli_runner(
            [
                "defensive",
                "--action",
                "harden",
                "--scan-result",
                str(sample_scan_result),
                "--json",
            ]
        )
        assert code == 0
        import json

        data = json.loads(out)
        assert "checks" in data
        assert "summary" in data

    def test_defensive_detect_sqli(self, cli_runner):
        """defensive detect SQLi."""
        code, out, err = cli_runner(
            ["defensive", "--action", "detect", "--data", "' OR 1=1 --", "--json"]
        )
        assert code == 0
        import json

        data = json.loads(out)
        assert "attacks" in data
        # Should detect SQLi
        assert any("sql" in a["attack"].lower() for a in data["attacks"])

    def test_defensive_detect_xss(self, cli_runner):
        """defensive detect XSS."""
        code, out, err = cli_runner(
            [
                "defensive",
                "--action",
                "detect",
                "--data",
                "<script>alert(1)</script>",
                "--json",
            ]
        )
        assert code == 0
        import json

        data = json.loads(out)
        assert "attacks" in data
        # Should detect XSS
        assert any("xss" in a["attack"].lower() for a in data["attacks"])

    def test_defensive_analyze_log(self, cli_runner, temp_dir):
        """defensive analyze-log with log file."""
        log_file = temp_dir / "test.log"
        log_file.write_text("""
192.168.1.1 - - [01/Jan/2024:00:00:00] "GET /login?user='OR'1'='1 HTTP/1.1" 401
192.168.1.2 - - [01/Jan/2024:00:00:01] "POST /login HTTP/1.1" 200
Failed password for root from 192.168.1.3
""")
        code, out, err = cli_runner(
            [
                "defensive",
                "--action",
                "analyze-log",
                "--log-file",
                str(log_file),
                "--json",
            ]
        )
        assert code == 0
        import json

        data = json.loads(out)
        assert "failed_logins" in data or "suspicious_ua" in data

    def test_defensive_json_output(self, cli_runner, sample_scan_result):
        """defensive with --json output."""
        code, out, err = cli_runner(
            [
                "defensive",
                "--action",
                "assess",
                "--scan-result",
                str(sample_scan_result),
                "--json",
            ]
        )
        assert code == 0
        import json

        data = json.loads(out)
        assert isinstance(data, dict)
