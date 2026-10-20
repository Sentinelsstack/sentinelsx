"""Integration tests for 'sentinelsx transform' command."""


class TestTransformCommand:
    """Test the transform subcommand."""

    def test_transform_help(self, cli_runner):
        """transform --help should show usage."""
        code, out, err = cli_runner(["transform", "--help"])
        assert code == 0
        assert "transform" in out.lower()
        assert "--recipe" in out

    def test_transform_requires_input(self, cli_runner):
        """transform without input should error."""
        code, out, err = cli_runner(["transform"])
        assert code != 0

    def test_transform_base64_to_hex(self, cli_runner):
        """transform with base64 to hex recipe."""
        code, out, err = cli_runner(
            ["transform", "SGVsbG8=", "--recipe", "from_base64,to_hex"]
        )
        assert code == 0
        assert "48656c6c6f" in out  # "Hello" in hex

    def test_transform_hex_to_base64(self, cli_runner):
        """transform with hex to base64 recipe."""
        code, out, err = cli_runner(
            ["transform", "48656c6c6f", "--recipe", "from_hex,to_base64"]
        )
        assert code == 0
        assert "SGVsbG8=" in out

    def test_transform_url_encoding(self, cli_runner):
        """transform with URL encoding/decoding."""
        code, out, err = cli_runner(["transform", "hello world", "--recipe", "to_url"])
        assert code == 0
        assert "hello%20world" in out

        code, out, err = cli_runner(
            ["transform", "hello%20world", "--recipe", "from_url"]
        )
        assert code == 0
        assert "hello world" in out

    def test_transform_html_encoding(self, cli_runner):
        """transform with HTML encoding/decoding."""
        code, out, err = cli_runner(
            ["transform", "<script>alert(1)</script>", "--recipe", "to_html"]
        )
        assert code == 0
        # HTML encoding escapes <script> to &lt;script&gt;
        assert "&lt;script&gt;" in out
        assert "&lt;/script&gt;" in out

        # Also test decoding
        code, out, err = cli_runner(
            [
                "transform",
                "&lt;script&gt;alert(1)&lt;/script&gt;",
                "--recipe",
                "from_html",
            ]
        )
        assert code == 0
        assert "<script>" in out
        assert "</script>" in out

    def test_transform_hashing(self, cli_runner):
        """transform with hashing operations."""
        code, out, err = cli_runner(["transform", "password", "--recipe", "md5"])
        assert code == 0
        # MD5 of "password" is 5f4dcc3b5aa765d61d8327deb882cf99
        assert "5f4dcc3b5aa765d61d8327deb882cf99" in out

        code, out, err = cli_runner(["transform", "password", "--recipe", "sha256"])
        assert code == 0
        # SHA256 of "password"
        assert len(out.strip()) == 64  # SHA256 hex length

    def test_transform_invalid_recipe(self, cli_runner):
        """transform with invalid recipe should error."""
        code, out, err = cli_runner(
            ["transform", "test", "--recipe", "nonexistent_operation"]
        )
        assert code != 0

    def test_transform_json_output(self, cli_runner):
        """transform with --json output."""
        code, out, err = cli_runner(
            ["transform", "SGVsbG8=", "--recipe", "from_base64,to_hex", "--json"]
        )
        assert code == 0
        import json

        data = json.loads(out)
        assert "result" in data
        assert data["result"] == "48656c6c6f"
