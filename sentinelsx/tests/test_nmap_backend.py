"""Unit tests for the nmap backend (no real nmap binary needed)."""

from __future__ import annotations

import pytest

import sentinelsx.modules.network.nmap_backend as nb
from sentinelsx.modules.network.results_parser import parse

#: Minimal realistic nmap XML output (2 ports, OS match, script, trace).
XML_FIXTURE = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -oX - -sT 127.0.0.1" start="1697500000" version="7.94" xmloutputversion="1.05">
<hostinfo name="localhost"/>
<host starttime="1697500000" endtime="1697500012">
  <status state="up" reason="conn-refused"/>
  <address addr="127.0.0.1" addrtype="ipv4"/>
  <hostnames><hostname name="localhost" type="PTR"/></hostnames>
  <ports>
    <extraports state="closed" count="95"/>
    <port protocol="tcp" portid="22">
      <state state="open" reason="syn-ack" reason_ttl="0"/>
      <service name="ssh" product="OpenSSH" version="8.9p1" method="probed" extrainfo="protocol 2.0" ostype="Linux"/>
      <script id="ssh-hostkey" output="  2048 abcdef:0"/>
    </port>
    <port protocol="tcp" portid="80">
      <state state="open" reason="syn-ack" reason_ttl="0"/>
      <service name="http" product="nginx" version="1.24.0"/>
    </port>
  </ports>
  <os>
    <osmatch name="Linux 5.x" accuracy="98" line="65037"/>
    <osmatch name="Windows 10" accuracy="30" line="12000"/>
  </os>
  <trace portproto="tcp" port="22">
    <hop ttl="1" ipaddr="192.168.1.1" rtt="1.23" host="gateway"/>
    <hop ttl="2" ipaddr="127.0.0.1" rtt="2.0" host=""/>
  </trace>
</host>
<runstats><finished time="1697500012" timestr="..." elapsed="12.34" summary="..."/></runstats>
</nmaprun>
"""

MALFORMED_XML = "<nmaprun><host>unfinished"

FAKE_BINARY = "C:/fake/nmap.exe"


class FakeCompleted:
    """Stand-in for subprocess.CompletedProcess."""

    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


# -- availability ------------------------------------------------------------


def test_nmap_available_false(monkeypatch):
    monkeypatch.setattr(nb.shutil, "which", lambda name: None)
    assert nb.nmap_available() is False


def test_nmap_available_true(monkeypatch):
    monkeypatch.setattr(nb.shutil, "which", lambda name: FAKE_BINARY)
    assert nb.nmap_available() is True


# -- nmap_scan error paths -----------------------------------------------------


def test_scan_raises_without_binary(monkeypatch):
    monkeypatch.setattr(nb.shutil, "which", lambda name: None)
    with pytest.raises(RuntimeError, match="nmap binary is required"):
        nb.nmap_scan("127.0.0.1")


def test_scan_rejects_bad_timing(monkeypatch):
    monkeypatch.setattr(nb.shutil, "which", lambda name: FAKE_BINARY)
    with pytest.raises(ValueError, match="timing"):
        nb.nmap_scan("127.0.0.1", timing=9)


def test_scan_rejects_bad_decoys(monkeypatch):
    monkeypatch.setattr(nb.shutil, "which", lambda name: FAKE_BINARY)
    with pytest.raises(ValueError):
        nb.nmap_scan("127.0.0.1", decoys="ME,bad host!")


def test_scan_rejects_invalid_target():
    with pytest.raises(ValueError):
        nb.nmap_scan("not a valid host!!")


# -- argv construction --------------------------------------------------------


def test_scan_builds_expected_argv(monkeypatch):
    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        return FakeCompleted(stdout=XML_FIXTURE)

    monkeypatch.setattr(nb.shutil, "which", lambda name: FAKE_BINARY)
    monkeypatch.setattr(nb.subprocess, "run", fake_run)
    nb.nmap_scan(
        "127.0.0.1",
        ports="22,80,443",
        scan_type="syn",
        version_detect=True,
        timing=4,
        scripts="vuln,safe",
        aggressive=True,
        traceroute=True,
        decoys="ME,192.168.1.7",
    )
    argv = captured["argv"]
    assert argv[0] == FAKE_BINARY
    assert "-oX" in argv and "-" == argv[argv.index("-oX") + 1]
    assert "-sS" in argv
    assert "-sV" in argv
    assert "-T4" in argv
    assert argv[argv.index("--script") + 1] == "vuln,safe"
    assert "-A" in argv
    assert "--traceroute" in argv
    assert argv[argv.index("-D") + 1] == "ME,192.168.1.7"
    assert argv[argv.index("-p") + 1] == "22,80,443"
    assert argv[-1] == "127.0.0.1"


def test_scan_connect_type_maps_st(monkeypatch):
    captured = {}

    def fake_run(argv, **kwargs):
        captured["argv"] = argv
        return FakeCompleted(stdout=XML_FIXTURE)

    monkeypatch.setattr(nb.shutil, "which", lambda name: FAKE_BINARY)
    monkeypatch.setattr(nb.subprocess, "run", fake_run)
    nb.nmap_scan("127.0.0.1", scan_type="connect")
    assert "-sT" in captured["argv"]


def test_scan_nonzero_exit(monkeypatch):
    monkeypatch.setattr(nb.shutil, "which", lambda name: FAKE_BINARY)
    monkeypatch.setattr(
        nb.subprocess,
        "run",
        lambda argv, **kw: FakeCompleted(stderr="boom", returncode=1),
    )
    with pytest.raises(RuntimeError, match="boom"):
        nb.nmap_scan("127.0.0.1")


# -- XML parsing ----------------------------------------------------------------


def test_parse_xml_full_fixture():
    raw = nb.parse_nmap_xml(XML_FIXTURE, target="127.0.0.1")
    assert raw["target"] == "127.0.0.1"
    assert "backend" not in raw  # parse_nmap_xml does not add backend

    ports = {p["port"]: p for p in raw["ports"]}
    assert set(ports) == {22, 80}
    ssh = ports[22]
    assert ssh["state"] == "open"
    assert ssh["service"] == "ssh"
    assert ssh["banner"].startswith("OpenSSH 8.9p1")
    http = ports[80]
    assert http["banner"] == "nginx 1.24.0"

    assert raw["os"]["guess"] == "Linux 5.x"
    assert abs(raw["os"]["confidence"] - 0.98) < 1e-9

    assert len(raw["scripts"]) == 1
    assert raw["scripts"][0]["id"] == "ssh-hostkey"

    assert [h["ipaddr"] for h in raw["traceroute"]] == ["192.168.1.1", "127.0.0.1"]
    assert raw["traceroute"][0]["host"] == "gateway"

    assert raw["hosts"][0]["hostname"] == "localhost"
    assert raw["elapsed"] == pytest.approx(12.34)


def test_parse_xml_malformed():
    with pytest.raises(RuntimeError, match="cannot parse"):
        nb.parse_nmap_xml(MALFORMED_XML)


def test_parse_xml_empty():
    raw = nb.parse_nmap_xml(
        '<nmaprun><runstats><finished elapsed="1.0"/></runstats></nmaprun>'
    )
    assert raw["ports"] == []
    assert raw["os"] is None


# -- integration with results_parser --------------------------------------------


def test_parse_into_scan_result():
    raw = nb.parse_nmap_xml(XML_FIXTURE, target="127.0.0.1", scan_type="-sT")
    raw["scan_type"] = "connect"
    raw["backend"] = "nmap"
    result = parse(raw)
    assert result.scan_type == "connect"
    host = result.hosts[0]
    assert host.address == "127.0.0.1"
    assert host.os_guess == "Linux 5.x"
    assert 22 in [p.number for p in host.open_ports()]
    # JSON round-trip must stay serialisable end to end.
    result.as_dict()
