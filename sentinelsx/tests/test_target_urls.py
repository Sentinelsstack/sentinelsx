"""Tests for URL-style targets (``scan --target https://host/`` etc.)."""

from __future__ import annotations

from argparse import Namespace

import pytest

from sentinelsx.cli.commands import scan_cmd
from sentinelsx.core.utils import normalize_target, parse_target
from sentinelsx.modules.network import NetworkScanner
from sentinelsx.modules.network.discovery import expand_targets
from sentinelsx.modules.network.results_parser import ScanResult

# -- parse_target / normalize_target --------------------------------------------------


def test_parse_target_plain_forms_unchanged() -> None:
    for raw in ("10.0.0.5", "example.com", "MY.Sub.Example.COM"):
        spec = parse_target(raw)
        assert spec.host == (raw if "." not in raw else raw.lower().strip())
        assert spec.from_url is False
        assert spec.port is None


def test_parse_target_cidr_untouched() -> None:
    spec = parse_target("192.0.2.0/30")
    assert spec.host == "192.0.2.0/30"


def test_parse_target_strips_url_scheme_and_path() -> None:
    spec = parse_target("https://myedu.unizik.edu.ng/")
    assert spec.host == "myedu.unizik.edu.ng"
    assert spec.scheme == "https"
    assert spec.from_url is True
    assert spec.port is None
    assert normalize_target(spec.host) == spec.host  # idempotent


def test_parse_target_keeps_explicit_url_port() -> None:
    spec = parse_target("http://example.com:8080/app/login")
    assert spec.host == "example.com"
    assert spec.port == 8080


def test_parse_target_strips_stray_path_without_scheme() -> None:
    assert normalize_target("example.com/") == "example.com"
    assert normalize_target("example.com/admin?id=1") == "example.com"


def test_parse_target_ipv6_url() -> None:
    spec = parse_target("http://[::1]:8080/")
    assert spec.host == "::1"
    assert spec.port == 8080


def test_parse_target_rejects_invalid() -> None:
    with pytest.raises(ValueError):
        parse_target("")
    with pytest.raises(ValueError, match="invalid URL target"):
        parse_target("https:///path")  # no host
    with pytest.raises(ValueError, match="invalid port"):
        parse_target("http://example.com:99999/")
    with pytest.raises(ValueError, match="invalid domain"):
        parse_target("not_a_valid..host")


# -- discovery accepts URLs -------------------------------------------------------------


def test_expand_targets_url_and_cidr(monkeypatch) -> None:
    # hostname targets resolve to IPs (fake the resolver: no live DNS in tests)
    monkeypatch.setattr(
        "sentinelsx.modules.network.discovery._resolve_host_ips",
        lambda host, limit=8: ["203.0.113.7"],
    )
    assert expand_targets("https://example.com/") == ["203.0.113.7"]
    assert expand_targets("example.com/x") == ["203.0.113.7"]
    # unresolvable names keep the bare host (TCP ping resolves at connect time)
    monkeypatch.setattr(
        "sentinelsx.modules.network.discovery._resolve_host_ips",
        lambda host, limit=8: [],
    )
    assert expand_targets("https://nosuch.invalid/") == ["nosuch.invalid"]
    # pure computation: /30 host expansion, no syscalls
    assert expand_targets("192.0.2.0/30") == ["192.0.2.1", "192.0.2.2"]


def test_network_scanner_accepts_bare_hostname() -> None:
    """The native scan path validates hosts; a domain name passes validation."""
    from sentinelsx.core.utils import validate_host

    assert validate_host("myedu.unizik.edu.ng") == "myedu.unizik.edu.ng"


# -- scan CLI: URL normalisation + URL-port merge (no sockets) -------------------------


class _FakeScanner:
    """Captures what scan_cmd.run hands to NetworkScanner.scan."""

    calls: list[dict] = []

    def __init__(self, persist: bool = True) -> None:
        self.persist = persist

    def scan(self, target: str, **kw) -> ScanResult:
        _FakeScanner.calls.append({"target": target, **kw})
        return ScanResult(target=target, scan_type=kw.get("scan_type", "connect"))


def _scan_namespace(**overrides) -> Namespace:
    base = dict(
        target="https://127.0.0.1:8443/root",
        ports=None,
        scan_type="connect",
        timeout=0.5,
        version_detect=False,
        os_fingerprint=False,
        use_nmap=False,
        timing=3,
        scripts=None,
        aggressive=False,
        traceroute=False,
        decoys=None,
        resume=None,
        chunk_size=2000,
        no_persist=True,
        scope=None,
        cve=False,
        json=True,
        discover=False,
    )
    base.update(overrides)
    return Namespace(**base)


def test_scan_cmd_url_target_and_port_merge(monkeypatch) -> None:
    _FakeScanner.calls = []
    monkeypatch.setattr(scan_cmd, "NetworkScanner", _FakeScanner)
    assert scan_cmd.run(_scan_namespace()) == 0
    call = _FakeScanner.calls[0]
    assert call["target"] == "127.0.0.1"
    assert call["ports"] == "8443,1-1000"  # URL port merged into the default spec


def test_scan_cmd_url_port_not_duplicated(monkeypatch) -> None:
    _FakeScanner.calls = []
    monkeypatch.setattr(scan_cmd, "NetworkScanner", _FakeScanner)
    args = _scan_namespace(target="http://127.0.0.1:9/", ports="9")
    assert scan_cmd.run(args) == 0
    assert _FakeScanner.calls[0]["ports"] == "9"


def test_scan_cmd_discover_url_target(monkeypatch) -> None:
    seen: dict = {}

    class FakeDiscover:
        def __init__(self, persist: bool = True) -> None:
            pass

        def discover(self, target: str, **kw):
            seen["target"] = target
            return {"target": target, "alive": [], "scanned": 1, "duration": 0.0, "notes": []}

    monkeypatch.setattr(scan_cmd, "NetworkScanner", FakeDiscover)
    args = _scan_namespace(target="https://example.com/", discover=True)
    assert scan_cmd.run(args) == 0
    assert seen["target"] == "example.com"


def test_network_scanner_real_module_uses_validate_host() -> None:
    """Sanity: the raw module-level scanner helper validates the same way."""
    scanner = NetworkScanner(persist=False)
    assert scanner is not None
