"""Tests for the WHOIS module: port-43 lookup and the RDAP-over-HTTPS fallback."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import sentinelsx.modules.recon.whois as w  # noqa: E402

# ----------------------------------------------------------------- candidates


def test_candidates_cap_at_three_attempts():
    """Deep hostnames are shortened from the left, at most 3 queries."""
    assert list(w._rdap_candidates("a.b.c.d.e.example.com")) == [
        "a.b.c.d.e.example.com",
        "b.c.d.e.example.com",
        "c.d.e.example.com",
    ]


def test_candidates_for_second_level_registry():
    """Full domain first, then shorter registrable suffixes, dropping the left label."""
    candidates = list(w._rdap_candidates("myedu.unizik.edu.ng"))
    assert candidates[0] == "myedu.unizik.edu.ng"
    assert candidates[1] == "unizik.edu.ng"
    assert len(candidates) == 3  # attempts are capped even for long domains


def test_candidates_for_plain_domain():
    assert list(w._rdap_candidates("example.com")) == ["example.com"]


def test_candidates_reject_bare_label():
    assert list(w._rdap_candidates("localhost")) == []


# ------------------------------------------------------------------- port 43


def test_port43_success_passes_through(monkeypatch: pytest.MonkeyPatch):
    """A working port-43 lookup is used directly and tagged as its source."""

    def fake_whois(domain: str, **_: Any) -> dict[str, Any]:
        assert domain == "example.com"
        return {
            "domain_name": "example.com",
            "registrar": "RESERVED-ICANN",
            "creation_date": "1995-08-14T04:00:00Z",
            "name_servers": ["A.IANA-SERVERS.ORG"],
        }

    monkeypatch.setattr(w.whois, "whois", fake_whois)
    result = w.lookup("example.com")
    assert result["source"] == "port43"
    assert result["registrar"] == "RESERVED-ICANN"
    assert result["name_servers"] == ["A.IANA-SERVERS.ORG"]


def test_port43_crash_returns_error_dict(monkeypatch: pytest.MonkeyPatch):
    """If everything fails the module returns an actionable error, not a raise."""
    from requests.exceptions import ConnectTimeout

    monkeypatch.setattr(
        w.whois, "whois", lambda *a, **k: (_ for _ in ()).throw(ConnectTimeout("boom"))
    )
    monkeypatch.setattr(
        w.requests, "get", lambda *a, **k: (_ for _ in ()).throw(ConnectTimeout("boom"))
    )
    result = w.lookup("example.com")
    assert result["source"] is None
    assert result["error"].startswith("WHOIS port 43: boom")
    assert "hint" in result["error"]
    assert "rdap" in result["error"].lower()


# ------------------------------------------------------------ RDAP fallback


def _rdap_payload() -> dict[str, Any]:
    return {
        "objectClassName": "domain",
        "ldhName": "unizik.edu.ng",
        "status": ["active", "autoRenewPeriod"],
        "events": [
            {"eventAction": "registration", "eventDate": "2010-04-01T10:00:00Z"},
            {"eventAction": "expiration", "eventDate": "2027-04-01T10:00:00Z"},
            {"eventAction": "last changed", "eventDate": "2026-01-05T08:00:00Z"},
        ],
        "nameservers": [
            {"ldhName": "ns1.unizik.edu.ng"},
            {"ldhName": "ns2.unizik.edu.ng"},
        ],
        "secureDNS": {"zoneSigned": False},
        "entities": [
            {
                "roles": ["registrar"],
                "vcardArray": [
                    "vcard",
                    [
                        ["version", {}, "text", "4.0"],
                        ["fn", {}, "text", "NIIA Registry"],
                        ["email", {}, "text", "cert@nic.net.ng"],
                    ],
                ],
            },
            {"roles": ["registrant"], "vcardArray": None},
        ],
    }


class _FakeResponse:
    def __init__(self, status: int, payload: dict[str, Any] | None = None):
        self.status_code = status
        self._payload = payload

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            import requests

            raise requests.HTTPError(f"{self.status_code}")

    def json(self) -> dict[str, Any]:
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


def test_empty_port43_record_falls_back_to_rdap(monkeypatch: pytest.MonkeyPatch):
    """python-whois answering all-None triggers the RDAP HTTPS fallback."""
    calls: list[str] = []

    def fake_whois(domain: str, **_: Any) -> dict[str, Any]:
        return {"domain_name": None, "registrar": None}

    def fake_get(url: str, **_: Any):
        calls.append(url)
        # first candidate (full subdomain) is 404, the registrable one answers
        if url.endswith("/myedu.unizik.edu.ng"):
            return _FakeResponse(404)
        return _FakeResponse(200, _rdap_payload())

    monkeypatch.setattr(w.whois, "whois", fake_whois)
    monkeypatch.setattr(w.requests, "get", fake_get)

    result = w.lookup("myedu.unizik.edu.ng")
    assert result["source"] == "rdap"
    assert len(calls) == 2
    assert result["domain"] == "unizik.edu.ng"
    assert result["queried_domain"] == "myedu.unizik.edu.ng"
    assert result["domain_name"] == "unizik.edu.ng"
    assert result["registrar"] == "NIIA Registry"
    assert result["emails"] == ["cert@nic.net.ng"]
    assert result["creation_date"] == "2010-04-01T10:00:00Z"
    assert result["expiration_date"] == "2027-04-01T10:00:00Z"
    assert result["name_servers"] == ["ns1.unizik.edu.ng", "ns2.unizik.edu.ng"]
    assert result["dnssec"] == "unsigned"
    assert "rdap.org" in result["whois_server"]


def test_port43_beats_rdap_when_it_has_data(monkeypatch: pytest.MonkeyPatch):
    """No RDAP request is made when port-43 returned usable data."""

    def fake_whois(domain: str, **_: Any) -> dict[str, Any]:
        return {"registrar": "OLD-SERVER"}

    def fail_get(*a: Any, **k: Any):
        raise AssertionError("RDAP must not be queried when port 43 works")

    monkeypatch.setattr(w.whois, "whois", fake_whois)
    monkeypatch.setattr(w.requests, "get", fail_get)
    assert w.lookup("example.com")["source"] == "port43"


def test_rdap_parse_helpers():
    payload = _rdap_payload()
    dates = w._rdap_events(payload)
    assert dates == {
        "creation_date": "2010-04-01T10:00:00Z",
        "expiration_date": "2027-04-01T10:00:00Z",
        "updated_date": "2026-01-05T08:00:00Z",
    }
    entity = w._registrar_entity(payload)
    assert w._vcard_value(entity, "fn") == "NIIA Registry"
    assert w._vcard_value(entity, "email") == "cert@nic.net.ng"
    assert w._vcard_value({"vcardArray": None}, "fn") is None


def test_rdap_url_uses_proxy_and_timeout(monkeypatch: pytest.MonkeyPatch):
    """RDAP requests go through the shared proxy helper with a bounded timeout."""
    seen: dict[str, Any] = {}

    def fake_get(url: str, **kwargs: Any):
        seen.update(kwargs, url=url)
        return _FakeResponse(200, _rdap_payload())

    monkeypatch.setattr(w.whois, "whois", lambda d, **k: {})
    monkeypatch.setattr(w.requests, "get", fake_get)
    w.lookup("example.com")
    assert seen["timeout"] == w.RDAP_TIMEOUT
    assert "proxies" in seen


def test_useful_record_detection():
    assert w._useful({"registrar": "x"}) is True
    assert w._useful({"registrar": None, "domain_name": None}) is False
    assert w._useful({"__error__": "timed out"}) is False
    assert w._useful(None) is False
