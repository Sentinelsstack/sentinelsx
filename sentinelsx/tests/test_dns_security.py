"""Tests for the recon DNS-security quick checks (SPF/DMARC/DNSSEC/DNSBL)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import dns.resolver
import pytest

import sentinelsx.modules.recon.dns_security as dsec
from sentinelsx.core.finding_map import results_to_findings
from sentinelsx.modules.recon import Recon


@dataclass
class FakeTXT:
    """dnspython TXT rdata stand-in."""

    strings: tuple[bytes, ...]

    def to_text(self) -> str:  # pragma: no cover - not used for TXT
        return b"".join(self.strings).decode()


@dataclass
class FakeIP:
    """dnspython A rdata stand-in."""

    address: str

    def to_text(self) -> str:
        return self.address


def _resolver_with(table: dict[tuple[str, str], list[Any]]):
    """Build a resolver stand-in raising NoAnswer for unknown entries."""

    class R:
        def resolve(self, name: str, rtype: str):
            if (name, rtype) not in table:
                raise dns.resolver.NoAnswer()
            return table[(name, rtype)]

    return R()


@pytest.fixture()
def table(monkeypatch):
    """Override the DNS resolver every dns_security helper uses."""
    t: dict[tuple[str, str], list[Any]] = {}
    monkeypatch.setattr(dsec, "_resolver", lambda timeout=3.0: _resolver_with(t))
    return t


# -- SPF / DMARC ------------------------------------------------------------------


def test_spf_present_and_absent(table) -> None:
    table[("mail.example.com", "TXT")] = [FakeTXT((b"v=spf1 a -all",))]
    res = dsec.check_spf("mail.example.com")
    assert res["present"] is True and res["record"].startswith("v=spf1")

    res = dsec.check_spf("bare.example.com")  # fixture table has no entry
    assert res["present"] is False and res["record"] is None


def test_spf_multiple_records_flagged(table) -> None:
    table[("multi.example.com", "TXT")] = [
        FakeTXT((b"v=spf1 a -all",)),
        FakeTXT((b"v=spf1 mx -all",)),
    ]
    res = dsec.check_spf("multi.example.com")
    assert res["present"] and res["multiple"]


def test_dmarc_policy_parsing(table) -> None:
    table[("_dmarc.pol.example.com", "TXT")] = [
        FakeTXT((b"v=DMARC1; p=quarantine; rua=mailto:d@example.com",))
    ]
    res = dsec.check_dmarc("pol.example.com")
    assert res["present"] and res["policy"] == "quarantine"

    table[("_dmarc.on.example.com", "TXT")] = [FakeTXT((b"v=DMARC1; p=none",))]
    res = dsec.check_dmarc("on.example.com")
    assert res["policy"] == "none"


# -- DNSSEC ------------------------------------------------------------------------


def test_dnssec_signed_and_unsigned(table) -> None:
    table[("signed.example.com", "DNSKEY")] = [FakeIP("257 3 8 ABC")]  # any rdata
    res = dsec.check_dnssec("signed.example.com")
    assert res["signed"] is True and res["dnskey_count"] == 1
    res = dsec.check_dnssec("unsigned.example.com")
    assert res["signed"] is False and res["dnskey_count"] == 0


# -- DNSBL --------------------------------------------------------------------------


def test_dnsbl_listed_and_clean(table) -> None:
    """Reverse-IP queries: a 127.0.0.0/8 answer means 'listed'."""
    ip = "1.2.3.4"
    reverse = "4.3.2.1"
    table[("bl.example.com", "A")] = [FakeIP(ip)]
    table[(f"{reverse}.zen.spamhaus.org", "A")] = [FakeIP("127.0.0.4")]  # listed!
    table[(f"{reverse}.b.barracudarecentral.org", "A")] = [FakeIP("127.0.0.6")]
    # the remaining zones answer NoAnswer (not listed)

    res = dsec.check_dnsbl("bl.example.com")
    assert res["ips"] == [ip]
    listings = res["listed"][ip]
    assert listings["zen.spamhaus.org"] is True
    assert listings["b.barracudarecentral.org"] is True
    assert listings["dnsbl.sorbs.net"] is False
    assert listings["bl.blocklist.de"] is False


def test_dnsbl_no_a_records(table) -> None:
    res = dsec.check_dnsbl("noa.example.com")
    assert res["ips"] == [] and res["listed"] == {}


def test_dnsbl_reports_clean_ip_only(table) -> None:
    table[("clean.example.com", "A")] = [FakeIP("203.0.113.9")]
    res = dsec.check_dnsbl("clean.example.com")
    assert all(not v for v in res["listed"]["203.0.113.9"].values())


# -- aggregation + facade + findings -------------------------------------------------


def test_full_report_and_facade(table, monkeypatch) -> None:
    table[("fac.example.com", "TXT")] = [FakeTXT((b"v=spf1 a -all",))]
    table[("_dmarc.fac.example.com", "TXT")] = [FakeTXT((b"v=DMARC1; p=reject",))]
    table[("fac.example.com", "DNSKEY")] = [FakeIP("257 3 8 ABC")]

    report = dsec.dns_security_report("fac.example.com")
    assert report["spf"]["present"] and report["dmarc"]["policy"] == "reject"
    assert report["dnssec"]["signed"]

    monkeypatch.setattr(
        dsec, "dns_security_report", lambda domain, timeout=3.0: report
    )
    result = Recon().run(
        "fac.example.com",
        passive=False,
        active=False,
        dns=False,
        whois=False,
        zone_transfer=False,
        dns_security=True,
    )
    assert result["dns_security"]["spf"]["record"].startswith("v=spf1")
    assert result["errors"] == []


def test_findings_from_dns_security() -> None:
    result = {
        "target": "bad.example.com",
        "dns_security": {
            "domain": "bad.example.com",
            "spf": {"record": None, "present": False, "multiple": False},
            "dmarc": {"record": None, "present": False, "policy": None},
            "dnssec": {"dnskey_count": 0, "signed": False},
            "dnsbl": {
                "ips": ["198.51.100.7"],
                "listed": {"198.51.100.7": {"zen.spamhaus.org": False, "dnsbl.sorbs.net": True}},
                "zones": ["zen.spamhaus.org", "dnsbl.sorbs.net"],
            },
        },
    }
    findings = results_to_findings("recon", result)
    by_cat = {f.category: f for f in findings}
    assert by_cat["spf"].severity == "low"
    assert by_cat["dmarc"].severity == "low"
    dnsbl = by_cat["dnsbl"]
    assert dnsbl.severity == "medium"
    assert dnsbl.raw is not None
    assert dnsbl.raw["zones"] == ["dnsbl.sorbs.net"]
    assert dnsbl.target == "bad.example.com"


def test_findings_dmarc_none_policy_is_info() -> None:
    result = {
        "target": "mon.example.com",
        "dns_security": {
            "domain": "mon.example.com",
            "spf": {"record": "v=spf1 a -all", "present": True, "multiple": False},
            "dmarc": {"record": "v=DMARC1; p=none", "present": True, "policy": "none"},
            "dnssec": {"dnskey_count": 2, "signed": True},
            "dnsbl": {"ips": [], "listed": {}, "zones": []},
        },
    }
    findings = results_to_findings("recon", result)
    dmarc = [f for f in findings if f.category == "dmarc"][0]
    assert dmarc.severity == "info"
    assert not [f for f in findings if f.category == "spf" or f.category == "dnsbl"]


def test_multiple_spf_records_medium() -> None:
    result = {
        "target": "multi.example.com",
        "dns_security": {
            "domain": "multi.example.com",
            "spf": {"record": "v=spf1 a -all", "present": True, "multiple": True},
            "dmarc": {"record": "v=DMARC1; p=reject", "present": True, "policy": "reject"},
            "dnssec": {"dnskey_count": 0, "signed": False},
            "dnsbl": {"ips": [], "listed": {}, "zones": []},
        },
    }
    findings = results_to_findings("recon", result)
    spf = [f for f in findings if f.category == "spf"][0]
    assert spf.severity == "medium"
