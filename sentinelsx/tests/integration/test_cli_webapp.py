"""Integration tests for 'sentinelsx webapp' command."""


class TestWebAppCommand:
    """Test the webapp subcommand."""

    def test_webapp_help(self, cli_runner):
        """webapp --help should show usage."""
        code, out, err = cli_runner(["webapp", "--help"])
        assert code == 0
        assert "crawl" in out.lower()
        assert "--target" in out
        assert "--dirs" in out
        assert "--waf" in out

    def test_webapp_requires_target(self, cli_runner):
        """webapp without target should error."""
        code, out, err = cli_runner(["webapp"])
        assert code != 0
        assert "target" in err.lower() or "required" in err.lower()

    def test_webapp_rejects_bad_target(self, cli_runner):
        """An invalid host must fail cleanly."""
        code, out, err = cli_runner(
            ["webapp", "--target", "http://", "--no-scan", "--json"]
        )
        assert code == 1
        assert "error" in (out + err).lower()


class TestWebAppWithMockedNetwork:
    """Test the webapp pipeline with patched facade calls."""

    def test_webapp_waf_json(self, cli_runner, monkeypatch):
        from sentinelsx.modules.web import WebApp

        def fake_run(self, target, **options):
            return {
                "target": target,
                "errors": [],
                "waf": {
                    "target": target,
                    "detected": True,
                    "waf": "Cloudflare",
                    "evidence": ["Cloudflare: signature 'cf-ray'"],
                },
            }

        monkeypatch.setattr(WebApp, "run", fake_run)
        code, out, err = cli_runner(
            ["webapp", "--target", "http://t.local", "--waf", "--no-scan", "--json"]
        )
        assert code == 0
        assert "Cloudflare" in out

    def test_webapp_human_output(self, cli_runner, monkeypatch):
        from sentinelsx.modules.web import WebApp

        def fake_run(self, target, **options):
            return {
                "target": target,
                "errors": [],
                "crawl": {
                    "target": target,
                    "pages": [target],
                    "forms": [],
                    "emails": ["admin@t.local"],
                    "errors": [],
                },
                "findings": [
                    {
                        "type": "missing_security_header",
                        "url": target,
                        "param": "",
                        "severity": "medium",
                        "confidence": "confirmed",
                        "evidence": "response does not set CSP",
                    }
                ],
            }

        monkeypatch.setattr(WebApp, "run", fake_run)
        code, out, err = cli_runner(["webapp", "--target", "http://t.local", "--crawl"])
        assert code == 0
        assert "MEDIUM" in out
        assert "admin@t.local" in out
