"""Integration tests for 'sentinelsx recon' command."""


class TestReconCommand:
    """Test the recon subcommand."""

    def test_recon_help(self, cli_runner):
        """recon --help should show usage."""
        code, out, err = cli_runner(["recon", "--help"])
        assert code == 0
        assert "reconnaissance" in out.lower()
        assert "--target" in out
        assert "--passive" in out
        assert "--dns" in out
        assert "--whois" in out

    def test_recon_requires_target(self, cli_runner):
        """recon without target should error."""
        code, out, err = cli_runner(["recon"])
        assert code != 0
        assert "target" in err.lower() or "required" in err.lower()

    def test_recon_passive_dns_whois_flags(self, cli_runner, monkeypatch):
        """recon with passive, dns, whois flags should be accepted.

        The backend calls are stubbed: the assertion is about argument wiring,
        not about the reachability of crt.sh/WHOIS from the test machine.
        """
        import sentinelsx.modules.recon._facade as facade

        monkeypatch.setattr(facade, "passive_enumeration", lambda *a, **k: set())
        monkeypatch.setattr(facade, "resolve_records", lambda *a, **k: {})
        monkeypatch.setattr(
            facade, "lookup", lambda *a, **k: {"domain": "example.com"}
        )

        code, out, err = cli_runner(
            [
                "recon",
                "--target",
                "example.com",
                "--passive",
                "--dns",
                "--whois",
                "--json",
            ]
        )
        assert code == 0

    def test_recon_json_output(self, cli_runner, monkeypatch):
        """--json should produce JSON output."""
        import json

        import sentinelsx.modules.recon._facade as facade

        monkeypatch.setattr(facade, "passive_enumeration", lambda *a, **k: set())

        code, out, err = cli_runner(
            ["recon", "--target", "example.com", "--passive", "--json"]
        )
        assert code == 0
        assert json.loads(out)["target"] == "example.com"


class TestReconWithMockedNetwork:
    """Test recon with mocked network calls."""

    def test_recon_passive_crtsh(self, cli_runner, monkeypatch):
        """Test passive enumeration via crt.sh (mocked)."""
        # Patch where the facade uses the function (it imports the name
        # directly), to avoid any real network dependency.
        import sentinelsx.modules.recon._facade as facade

        def mock_passive(*args, **kwargs):
            return {"sub.example.com", "test.example.com"}

        monkeypatch.setattr(facade, "passive_enumeration", mock_passive)

        code, out, err = cli_runner(
            ["recon", "--target", "example.com", "--passive", "--json"]
        )
        assert code == 0
        assert "sub.example.com" in out or "test.example.com" in out
