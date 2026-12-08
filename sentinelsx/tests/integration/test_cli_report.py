"""Integration tests for 'sentinelsx report' command."""

from pathlib import Path

#: The repository checkout (the directory that holds the ``sentinelsx`` package).
PROJECT_ROOT = Path(__file__).resolve().parents[3]


class TestReportCommand:
    """Test the report subcommand."""

    def test_report_help(self, cli_runner):
        """report --help should show usage."""
        code, out, err = cli_runner(["report", "--help"])
        assert code == 0
        assert "report" in out.lower()
        assert "--input" in out
        assert "--format" in out
        assert "--output" in out
        assert "json" in out
        assert "html" in out
        assert "pdf" in out

    def test_report_requires_input(self, cli_runner):
        """report without --input should error."""
        code, out, err = cli_runner(["report"])
        assert code != 0

    def test_report_requires_format(self, cli_runner, temp_dir):
        """report without --format should error."""
        input_file = temp_dir / "scan.json"
        input_file.write_text('{"target": "127.0.0.1"}')
        code, out, err = cli_runner(["report", "--input", str(input_file)])
        assert code != 0

    def test_report_requires_output(self, cli_runner, temp_dir):
        """report without --output should error."""
        input_file = temp_dir / "scan.json"
        input_file.write_text('{"target": "127.0.0.1"}')
        code, out, err = cli_runner(
            ["report", "--input", str(input_file), "--format", "json"]
        )
        assert code != 0

    def test_report_json_format(self, cli_runner, sample_scan_result, temp_dir):
        """report JSON format."""
        output_file = temp_dir / "report.json"
        code, out, err = cli_runner(
            [
                "report",
                "--input",
                str(sample_scan_result),
                "--format",
                "json",
                "--output",
                str(output_file),
            ]
        )
        assert code == 0
        assert output_file.exists()
        import json

        data = json.loads(output_file.read_text())
        assert "meta" in data
        assert "scan" in data

    def test_report_html_format(self, cli_runner, sample_scan_result, temp_dir):
        """report HTML format."""
        output_file = temp_dir / "report.html"
        code, out, err = cli_runner(
            [
                "report",
                "--input",
                str(sample_scan_result),
                "--format",
                "html",
                "--output",
                str(output_file),
            ]
        )
        assert code == 0
        assert output_file.exists()
        content = output_file.read_text()
        assert "<html" in content.lower()
        assert "SentinelsX" in content

    def test_report_pdf_format(self, cli_runner, sample_scan_result, temp_dir):
        """report PDF format."""
        output_file = temp_dir / "report.pdf"
        code, out, err = cli_runner(
            [
                "report",
                "--input",
                str(sample_scan_result),
                "--format",
                "pdf",
                "--output",
                str(output_file),
            ]
        )
        assert code == 0
        assert output_file.exists()
        assert output_file.stat().st_size > 0

    def test_report_invalid_format(self, cli_runner, sample_scan_result, temp_dir):
        """report with invalid format should error."""
        output_file = temp_dir / "report.xyz"
        code, out, err = cli_runner(
            [
                "report",
                "--input",
                str(sample_scan_result),
                "--format",
                "xyz",
                "--output",
                str(output_file),
            ]
        )
        assert code != 0

    def test_report_with_defensive_data(self, cli_runner, sample_scan_result, temp_dir):
        """report with combined scan + defensive data."""
        # First run defensive to get assessment
        import subprocess
        import sys

        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "sentinelsx.cli.main",
                "defensive",
                "--action",
                "assess",
                "--scan-result",
                str(sample_scan_result),
                "--json",
            ],
            capture_output=True,
            text=True,
            cwd=str(PROJECT_ROOT),
        )
        if result.returncode == 0:
            import json

            assessment = json.loads(result.stdout)
            combined = {
                "scan": json.loads(sample_scan_result.read_text()),
                "assessment": assessment,
            }
            combined_file = temp_dir / "combined.json"
            combined_file.write_text(json.dumps(combined))

            output_file = temp_dir / "report.html"
            code, out, err = cli_runner(
                [
                    "report",
                    "--input",
                    str(combined_file),
                    "--format",
                    "html",
                    "--output",
                    str(output_file),
                ]
            )
            assert code == 0
            assert output_file.exists()
