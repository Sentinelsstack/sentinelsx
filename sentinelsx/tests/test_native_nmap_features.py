"""Unit tests for native nmap-equivalent features (no real network needed).

Covers: timing templates, host discovery expansion + TCP ping, service
probes (with a fake socket), and the native traceroute hop walker.
"""

from __future__ import annotations

import pytest

import sentinelsx.modules.network.discovery as discovery
import sentinelsx.modules.network.service_probes as probes
import sentinelsx.modules.network.timing as timing
import sentinelsx.modules.network.traceroute as traceroute_mod

# -- timing ---------------------------------------------------------------------


class TestTiming:
    def test_profiles_exist(self):
        assert set(timing.PROFILES) == {0, 1, 2, 3, 4, 5}

    def test_paranoia_slower_than_insane(self):
        assert timing.PROFILES[0].probe_delay > 0
        assert timing.PROFILES[0].max_workers == 1
        assert timing.PROFILES[5].max_workers > 300
        assert timing.PROFILES[5].probe_delay == 0

    def test_get_timing_none_defaults(self):
        assert timing.get_timing(None).template == 3

    def test_get_timing_invalid(self):
        with pytest.raises(ValueError):
            timing.get_timing(9)


# -- discovery ---------------------------------------------------------------


class TestExpansion:
    def test_single_ip(self):
        assert discovery.expand_targets("10.0.0.5") == ["10.0.0.5"]

    def test_cidr_hosts(self):
        ips = discovery.expand_targets("192.168.1.0/30")
        assert ips == ["192.168.1.1", "192.168.1.2"]

    def test_cidr_too_large(self):
        with pytest.raises(ValueError, match="too large"):
            discovery.expand_targets("10.0.0.0/8")

    def test_hostname_resolves(self):
        with pytest.raises(ValueError):
            discovery.expand_targets("this-host-does-not-exist-tld!!")


class TestDiscover:
    def test_discover_tcp_ping_found(self, monkeypatch):
        def fake_ping(ip, port):
            if ip.endswith(".1"):
                return ip, 1.5
            return None

        monkeypatch.setattr(discovery, "_tcp_sweep", None)
        monkeypatch.setattr(discovery, "_icmp_sweep", lambda *a, **kw: None)
        monkeypatch.setattr(discovery, "_arp_sweep", lambda *a, **kw: None)

        # use a captured tcp sweep replacement
        def tcp_sweep(ips, ports, profile, alive, notes):
            for ip in ips:
                hit = fake_ping(ip, 80)
                if hit:
                    found_ip, rtt = hit
                    alive[found_ip] = {
                        "ip": found_ip,
                        "hostname": "",
                        "mac": "",
                        "rtt": rtt,
                        "methods": ["tcp-ping"],
                    }

        monkeypatch.setattr(discovery, "_tcp_sweep", tcp_sweep)
        monkeypatch.setattr(discovery, "_reverse_lookup", lambda ip: f"host{ip}")

        result = discovery.discover("192.168.60.0/30", methods=("tcp",), timing=5)
        assert result["alive"][0]["ip"] == "192.168.60.1"
        assert result["alive"][0]["methods"] == ["tcp-ping"]
        assert result["alive"][0]["hostname"] == "host192.168.60.1"
        assert result["alive"][0]["rtt"] == 1.5
        assert result["scanned"] == 2
        assert result["notes"] == []

    def test_discover_note_for_arpon_remote(self, monkeypatch):
        # Loopback is "remote" relative to the patched local address, so the
        # ARP restriction still fires - without a real internet round trip.
        monkeypatch.setattr(discovery, "_local_addresses", lambda: ["10.9.9.9"])
        result = discovery.discover("127.0.0.1", methods=("tcp", "arp"), timing=0)
        assert any("ARP" in note for note in result["notes"])


# -- service probes ------------------------------------------------------------


class FakeSocket:
    """Scripted socket for probe tests."""

    def __init__(self, recv_script=None, raise_on_recv=False):
        self.recv_script = list(recv_script or [])
        self.sent = []
        self.raise_on_recv = raise_on_recv
        self.closed = False
        self._buffer = b""

    def settimeout(self, value):
        pass

    def sendall(self, data):
        self.sent.append(data)

    def recv(self, size):
        if self.raise_on_recv:
            raise OSError("reset by peer")
        if self.recv_script:
            item = self.recv_script.pop(0)
            if isinstance(item, Exception):
                raise item
            return item
        return self._buffer

    def close(self):
        self.closed = True


class TestProbes:
    def test_ftp_anon_allowed(self, monkeypatch):
        fake = FakeSocket(
            [b"220 vsftpd ready\r\n", b"331 anonymous ok\r\n", b"230 logged in\r\n"]
        )
        monkeypatch.setattr(probes, "_connect", lambda h, p, t: fake)
        out = probes.probe_ftp("127.0.0.1", 21)
        assert out.startswith("220")
        assert "Anonymous login ALLOWED" in out

    def test_ssh_banner(self, monkeypatch):
        fake = FakeSocket([b"SSH-2.0-OpenSSH_9.7p1\r\n"])
        monkeypatch.setattr(probes, "_connect", lambda h, p, t: fake)
        assert probes.probe_ssh("127.0.0.1", 22) == "SSH-2.0-OpenSSH_9.7p1"

    def test_redis_ping(self, monkeypatch):
        fake = FakeSocket([b"+PONG\r\n"])
        monkeypatch.setattr(probes, "_connect", lambda h, p, t: fake)
        assert "unauthenticated access" in probes.probe_redis("127.0.0.1", 6379)

    def test_mysql_greeting(self, monkeypatch):
        # [3B len=21][seq 0][proto 10][server version "8.0.36"][null][...]
        payload = (
            b"\x15\x00\x00\x00\x0a8.0.36\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"
            b"\x00\x00\x00mysql_native_password\x00"
        )
        fake = FakeSocket([payload])
        monkeypatch.setattr(probes, "_connect", lambda h, p, t: fake)
        out = probes.probe_mysql("127.0.0.1", 3306)
        assert "8.0.36" in out
        assert "mysql_native_password" in out

    def test_run_probes_unknown_name(self):
        with pytest.raises(ValueError, match="unknown probe"):
            probes.run_probes("127.0.0.1", [], selected="not-a-probe")

    def test_run_probes_registry_default(self, monkeypatch):
        hits = []

        def fake_impl(host, port, timeout):
            hits.append((host, port))
            return f"result {port}"

        monkeypatch.setitem(probes._IMPLEMENTATIONS, "ssh", fake_impl)
        open_ports = [
            {"port": 22, "state": "open", "service": "ssh", "banner": ""},
            {"port": 12345, "state": "open", "service": "", "banner": ""},
        ]
        scripts = probes.run_probes("127.0.0.1", open_ports, selected="default")
        assert [s["port"] for s in scripts] == [22]
        assert scripts[0]["id"] == "ssh"
        assert scripts[0]["output"] == "result 22"

    def test_run_probes_service_hint_unknown_port(self, monkeypatch):
        monkeypatch.setitem(
            probes._IMPLEMENTATIONS,
            "http",
            lambda h, p, t: "HTTP/1.1 200 OK",
        )
        open_ports = [{"port": 9001, "state": "open", "service": "http", "banner": ""}]
        scripts = probes.run_probes("127.0.0.1", open_ports, selected="default")
        assert scripts[0]["id"] == "http"

    def test_probe_never_crashes_on_oserror(self, monkeypatch):
        fake = FakeSocket(raise_on_recv=True)
        monkeypatch.setattr(probes, "_connect", lambda h, p, t: fake)
        assert "no MySQL greeting" in probes.probe_mysql("127.0.0.1", 3306)


# -- traceroute ------------------------------------------------------------------


class TestTraceroute:
    def _fake_probe(self, hops_spec):
        """Build a _probe_ttl replacement from {ttl: (reached, hop_or_None)}."""
        calls = []

        def fake_probe(host, port, ttl, timeout):
            calls.append(ttl)
            return hops_spec.get(ttl, (False, None))

        return fake_probe, calls

    def test_full_path(self, monkeypatch):
        ttl_reached = 3
        fake, calls = self._fake_probe(
            {
                ttl: (
                    ttl == ttl_reached,
                    {
                        "ttl": ttl,
                        "ipaddr": f"10.0.0.{ttl}",
                        "rtt": ttl * 1.1,
                        "host": "",
                        "type": "time-exceeded" if ttl < ttl_reached else "rst",
                    },
                )
                for ttl in range(1, ttl_reached + 1)
            }
        )
        monkeypatch.setattr(traceroute_mod, "_probe_ttl", fake)
        result = traceroute_mod.traceroute("203.113.0.7")
        assert result["reached"] is True
        assert len(result["hops"]) == 3
        assert result["hops"][-1]["ipaddr"] == "10.0.0.3"
        assert calls == [1, 2, 3]

    def test_unreachable_max_hops(self, monkeypatch):
        fake, _ = self._fake_probe({})
        monkeypatch.setattr(traceroute_mod, "_probe_ttl", fake)
        result = traceroute_mod.traceroute("203.113.0.7", max_hops=5)
        assert result["reached"] is False
        assert result["hops"] == []


# -- native scanner wiring --------------------------------------------------------


class TestNativeScannerTiming:
    def test_scan_includes_timing_label(self, monkeypatch):
        from sentinelsx.modules.network import native_scanner

        monkeypatch.setattr(
            native_scanner,
            "_tcp_connect_scan",
            lambda *a, **kw: [
                {"port": 443, "state": "closed", "service": "", "banner": ""}
            ],
        )
        raw = native_scanner.scan("127.0.0.1", ports="443", timing=4)
        assert raw["timing"] == "T4"

    def test_scan_default_timing_label(self, monkeypatch):
        from sentinelsx.modules.network import native_scanner

        monkeypatch.setattr(
            native_scanner,
            "_tcp_connect_scan",
            lambda *a, **kw: [],
        )
        raw = native_scanner.scan("127.0.0.1", ports="443")
        assert raw["timing"] == "T3"
