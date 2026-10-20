"""Integration tests for 'sentinelsx scan --use-nmap' (backend mocked)."""


class TestScanNmapCLI:
    def test_use_nmap_falls_back_to_native_when_missing(self, cli_runner, monkeypatch):
        """A missing nmap binary must degrade gracefully to the native scanner."""
        import sentinelsx.modules.network.nmap_backend as nb

        monkeypatch.setattr(nb, "nmap_available", lambda: False)

        def fail(*args, **kwargs):
            raise AssertionError("nmap backend must not run without the binary")

        monkeypatch.setattr(nb, "nmap_scan", fail)
        code, out, _err = cli_runner(
            [
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "9",
                "--use-nmap",
                "--timing",
                "4",
                "--json",
                "--no-persist",
            ]
        )
        assert code == 0
        assert '"backend": "nmap"' not in out

    def test_fallback_flag_recorded_in_raw(self, monkeypatch):
        """NetworkScanner.scan must tag native fallback runs in raw."""
        import sentinelsx.modules.network.nmap_backend as nb
        from sentinelsx.modules.network import NetworkScanner

        monkeypatch.setattr(nb, "nmap_available", lambda: False)
        scanner = NetworkScanner(persist=False)
        result = scanner.scan("127.0.0.1", ports="9", use_nmap=True)
        assert result.raw.get("nmap_fallback") is True
        assert result.raw.get("backend") != "nmap"

    def test_use_nmap_fallback_warns_in_human_output(self, cli_runner, monkeypatch):
        import sentinelsx.modules.network.nmap_backend as nb

        monkeypatch.setattr(nb, "nmap_available", lambda: False)
        code, out, _err = cli_runner(
            [
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "9",
                "--use-nmap",
                "--no-persist",
            ]
        )
        assert code == 0
        assert "built-in scanner" in out

    def test_use_nmap_aggressive_still_needs_binary(self, cli_runner, monkeypatch):
        """--aggressive/--decoys cannot be replicated natively: still an error."""
        import sentinelsx.modules.network.nmap_backend as nb

        monkeypatch.setattr(nb, "nmap_available", lambda: False)
        code, out, err = cli_runner(
            [
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "9",
                "--aggressive",
                "--json",
                "--no-persist",
            ]
        )
        assert code == 1
        assert "aggressive" in (out + err).lower()

    def test_use_nmap_flag_accepted(self, cli_runner):
        """--use-nmap with other flags should parse (backend availability checked at run)."""
        code, out, err = cli_runner(
            [
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "80",
                "--use-nmap",
                "--no-persist",
                "--json",
            ]
        )
        # nmap binary is likely absent in CI; a clean error message is success too.
        assert code in (0, 1)
        if code == 1:
            assert "error" in (out + err).lower()

    def test_nmap_options_auto_enable_backend(self, cli_runner, monkeypatch):
        """--decoys / --aggressive alone must switch to the nmap backend."""
        called = {}

        def fake_nmap_scan(*args, **kwargs):
            called["kwargs"] = kwargs
            return self._raw_stub()

        import sentinelsx.modules.network.nmap_backend as nb

        monkeypatch.setattr(nb, "nmap_available", lambda: True)
        monkeypatch.setattr(nb, "nmap_scan", fake_nmap_scan)
        code, out, err = cli_runner(
            [
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "80",
                "--decoys",
                "ME,10.0.0.7",
                "--json",
                "--no-persist",
            ]
        )
        assert code == 0
        assert "enabling --use-nmap" in out.lower() or "note" in out.lower()
        assert called["kwargs"]["decoys"] == "ME,10.0.0.7"

    def test_timing_runs_natively_now(self, cli_runner, monkeypatch):
        """--timing must run the native scanner (no auto nmap switch)."""
        import json

        import sentinelsx.modules.network.nmap_backend as nb

        def fail(*args, **kwargs):  # backend must not be used
            raise AssertionError("nmap backend should not run for --timing alone")

        monkeypatch.setattr(nb, "nmap_scan", fail)
        # The native connect scan to a closed port is fast and offline.
        code, out, err = cli_runner(
            [
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "9",
                "--timing",
                "4",
                "--json",
                "--no-persist",
            ]
        )
        assert code == 0
        payload = json.loads(out)
        assert payload["hosts"][0]["ports"][0]["port"] == 9

    def test_nmap_json_output_roundtrip(self, cli_runner, monkeypatch):
        import json

        import sentinelsx.modules.network.nmap_backend as nb

        monkeypatch.setattr(nb, "nmap_available", lambda: True)
        monkeypatch.setattr(nb, "nmap_scan", lambda *a, **kw: self._raw_stub())
        code, out, err = cli_runner(
            [
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "22,80",
                "--use-nmap",
                "--scripts",
                "ssh-hostkey",
                "--no-persist",
                "--json",
            ]
        )
        assert code == 0
        payload = json.loads(out)
        assert payload["target"] == "127.0.0.1"
        ports = payload["hosts"][0]["ports"]
        assert {p["port"] for p in ports} == {22, 80}

    def test_nmap_human_output_includes_scripts(self, cli_runner, monkeypatch):
        import sentinelsx.modules.network.nmap_backend as nb

        monkeypatch.setattr(nb, "nmap_available", lambda: True)
        monkeypatch.setattr(nb, "nmap_scan", lambda *a, **kw: self._raw_stub())
        code, out, err = cli_runner(
            [
                "scan",
                "--target",
                "127.0.0.1",
                "--ports",
                "22,80",
                "--use-nmap",
                "--no-persist",
            ]
        )
        assert code == 0
        assert "ssh-hostkey" in out

    @staticmethod
    def _raw_stub():
        return {
            "target": "127.0.0.1",
            "scan_type": "syn",
            "backend": "nmap",
            "nmap_args": "nmap -oX - -sS 127.0.0.1",
            "ports": [
                {
                    "port": 22,
                    "state": "open",
                    "service": "ssh",
                    "banner": "OpenSSH 8.9p1",
                },
                {
                    "port": 80,
                    "state": "open",
                    "service": "http",
                    "banner": "nginx 1.24.0",
                },
            ],
            "hosts": [
                {
                    "address": "127.0.0.1",
                    "hostname": "localhost",
                    "up": True,
                    "ports": [
                        {
                            "port": 22,
                            "state": "open",
                            "service": "ssh",
                            "banner": "OpenSSH 8.9p1",
                        },
                        {
                            "port": 80,
                            "state": "open",
                            "service": "http",
                            "banner": "nginx 1.24.0",
                        },
                    ],
                    "os": {"guess": "Linux 5.x", "confidence": 0.98},
                    "traceroute": [],
                }
            ],
            "scripts": [{"port": 22, "id": "ssh-hostkey", "output": "  2048 abc:0"}],
            "os": {"guess": "Linux 5.x", "confidence": 0.98},
            "traceroute": [],
            "started_at": None,
            "finished_at": None,
            "elapsed": 1.5,
            "duration": 1.5,
        }
