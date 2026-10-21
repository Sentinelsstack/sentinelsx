"""Tests for the canonical findings spine (core.findings + core.finding_map)."""

from __future__ import annotations

import pytest

from sentinelsx.core import findings as F
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.core.finding_map import (
    from_defensive,
    from_password_brute,
    from_password_crack,
    from_recon,
    from_scan,
    from_webapp,
    persist_results,
    results_to_findings,
)

# -- Finding model --------------------------------------------------------------


def test_severity_normalisation() -> None:
    forced = {
        "Critical": "critical",
        "SEVERE": "high",
        "warning": "low",
        "informational": "info",
        "None": "info",
        "": "info",
    }
    for raw, expected in forced.items():
        assert F.normalise_severity(raw) == expected
    assert F.normalise_severity("banana") == "info"


def test_finding_defaults_and_cvss() -> None:
    """A finding never gets an invented CVSS score (that was a lie)."""
    finding = F.Finding(module="webapp", category="web-vuln", title="  x  ")
    assert finding.severity == "info"
    assert finding.cvss is None
    assert finding.cvss_source == "none"
    assert finding.title == "x"
    assert finding.port is None
    assert finding.status == "new"
    assert finding.confidence == ""
    critical = F.Finding(
        module="webapp", category="web-vuln", title="y", severity="CRITICAL"
    )
    assert critical.severity == "critical"
    assert critical.cvss is None
    # an explicit score is kept and marked as computed
    scored = F.Finding(
        module="webapp",
        category="web-vuln",
        title="z",
        severity="critical",
        cvss=9.8,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    )
    assert scored.cvss == 9.8
    assert scored.cvss_source == "computed"


def test_fingerprint_stability() -> None:
    a = F.Finding(module="scan", category="port", title="t", target="h", port=80)
    b = F.Finding(module="scan", category="port", title="t", target="h", port=80)
    c = F.Finding(module="scan", category="port", title="t", target="h", port=81)
    d = F.Finding(module="scan", category="port", title="t", target="h", port=80)
    d.discovered_at = "2099-01-01T00:00:00Z"  # time must not change identity
    assert a.fingerprint == b.fingerprint == d.fingerprint
    assert c.fingerprint != a.fingerprint
    # rank
    assert a.rank() < F.Finding(
        module="scan", category="port", title="z", severity="critical"
    ).rank()


def test_roundtrip_dict() -> None:
    finding = F.Finding(
        module="defensive",
        category="vulnerability",
        title="weak policy",
        severity="medium",
        target="10.0.0.5",
        port=22,
        evidence="desc",
        remediation="fix",
        raw={"anything": ["goes", "here"]},
    )
    restored = F.Finding.from_dict(finding.to_dict())
    assert restored.severity == finding.severity
    assert restored.port == 22
    assert restored.raw == {"anything": ["goes", "here"]}
    assert restored.fingerprint == finding.fingerprint

    tolerant = F.Finding.from_dict({"module": "recon", "severity": "HIGH", "port": "80"})
    assert tolerant.module == "recon"
    assert tolerant.severity == "high"
    assert tolerant.port == 80
    assert tolerant.port == int(tolerant.port)


def test_dedupe_keeps_first() -> None:
    def dup() -> F.Finding:
        return F.Finding(
            module="scan", category="port", title="same", target="h", port=22
        )

    other = F.Finding(module="scan", category="port", title="other", target="h")
    kept = F.dedupe([dup(), other, dup()])
    assert len(kept) == 2
    assert kept[0].title == "same"


def test_summarize_counts_all_severities() -> None:
    data = [
        F.Finding(module="scan", category="port", title="a", severity="high"),
        F.Finding(module="scan", category="port", title="b", severity="critical"),
    ]
    summary = F.summarize(data)
    assert summary["total"] == 2
    assert summary["by_severity"]["high"] == 1
    assert summary["by_severity"]["info"] == 0


# -- adapters -------------------------------------------------------------------


def test_from_scan_native() -> None:
    raw = {
        "target": "10.0.0.5",
        "scan_type": "connect",
        "ports": [
            {"port": 80, "state": "open", "service": "http", "banner": "Server: nginx"},
            {"port": 81, "state": "closed", "service": "", "banner": ""},
        ],
        "os": {"guess": "Linux", "ttl": 64, "window": 512, "confidence": 0.7},
    }
    result = from_scan(raw)
    ports = [f for f in result if f.category == "port"]
    host = [f for f in result if f.category == "host"]
    assert len(ports) == 1  # closed ports produce nothing
    assert ports[0].target == "10.0.0.5"
    assert ports[0].port == 80
    # the banner lives in evidence, the service in the title
    assert ports[0].evidence == "Server: nginx" and "nginx" in ports[0].evidence
    assert "port 80" in ports[0].title and ports[0].severity == "info"
    assert len(host) == 1 and host[0].title == "OS fingerprint: Linux"
    assert host[0].raw == raw["os"]


def test_from_scan_nmap_dialect() -> None:
    raw = {
        "target": "10.0.0.9",
        "hosts": [
            {
                "address": "10.0.0.9",
                "hostname": "web",
                "up": True,
                "ports": [
                    {"port": 443, "state": "open", "service": "https", "banner": "nginx 1.25"}
                ],
                "os": {"guess": "Debian", "confidence": 0.9},
            }
        ],
        "scripts": [
            {"port": 443, "id": "http-title", "output": "Example"}
        ],
    }
    result = from_scan(raw)
    assert [f.port for f in result if f.category == "port"] == [443]
    scripts = [f for f in result if f.category == "service-script"]
    assert len(scripts) == 1 and scripts[0].evidence == "Example"
    host = [f for f in result if f.category == "host"]
    assert host[0].target == "10.0.0.9"


def test_from_webapp_dialect() -> None:
    result = from_webapp(
        {
            "findings": [
                {
                    "type": "reflected_xss",
                    "url": "http://a/x?q=1",
                    "param": "q",
                    "severity": "low",  # floor logic never raises this
                    "confidence": "confirmed",
                    "evidence": "e<script>",
                },
                {
                    "type": "sqli_error_based",
                    "url": "http://a/item?id=1",
                    "param": "id",
                    "severity": "high",
                    "confidence": "possible",  # even unconfirmed stays critical
                    "evidence": "mysql syntax error",
                },
                {
                    "type": "insecure_cookie",
                    "url": "http://a/",
                    "param": "",
                    "severity": "low",
                    "confidence": "confirmed",
                    "evidence": "Set-Cookie: sid=1",
                },
            ]
        }
    )
    xss = result[0]
    assert xss.severity == "low" and xss.title == "Reflected XSS"
    assert xss.evidence.startswith("param=q ")
    assert xss.remediation and xss.target == "http://a/x?q=1"
    sqli = result[1]
    assert sqli.severity == "critical"  # floor enforced
    cookie = result[2]
    assert cookie.title == "Insecure cookie flags"


def test_from_defensive_direct_mapping() -> None:
    result = from_defensive(
        {
            "findings": [
                {
                    "host": "10.0.0.5",
                    "port": 21,
                    "service": "ftp",
                    "name": "Anonymous FTP enabled",
                    "severity": "medium",
                    "cvss": 5.3,
                    "description": "banner shows anon login",
                    "remediation": "disable anon",
                }
            ]
        }
    )
    assert len(result) == 1
    f = result[0]
    assert f.module == "defensive" and f.category == "vulnerability"
    assert f.target == "10.0.0.5" and f.port == 21 and f.cvss == 5.3
    assert f.remediation == "disable anon"


def test_from_recon_zone_transfer_and_tech() -> None:
    result = from_recon(
        {
            "target": "example.com",
            "zone_transfer": [{"server": "ns1", "records": ["a"]}],
            "technologies": {
                "url": "http://example.com",
                "technologies": [
                    {"name": "nginx", "category": "server", "confidence": 0.9}
                ],
            },
        }
    )
    zt = [f for f in result if f.category == "zone-transfer"]
    techs = [f for f in result if f.category == "technology"]
    assert len(zt) == 1 and zt[0].severity == "low"
    assert len(techs) == 1 and techs[0].severity == "info"
    # assets (subdomains/dns/whois) never become findings
    none_extra = from_recon({"target": "x", "subdomains_active": ["a", "b"]})
    assert none_extra == []


def test_from_password_brute_never_stores_passwords() -> None:
    result = from_password_brute(
        {
            "service": "http-basic",
            "host": "10.0.0.5",
            "port": 80,
            "attempts": 123,
            "credentials": [{"username": "admin", "password": "s3cret"}],
        }
    )
    assert len(result) == 1
    f = result[0]
    blob = repr(f.to_dict()) + repr(f.raw)
    assert "s3cret" not in blob
    assert "admin" in blob and "password" not in (f.raw or {})
    assert f.severity == "high" and f.port == 80


def test_from_password_crack_hash_prefix_only() -> None:
    digest = "5f4dcc3b5aa765d61d8327deb882cf99"  # fully public test hash
    result = from_password_crack(
        {"algorithm": "md5", "found": 1, "total": 1, "cracked": [{"hash": digest, "password": "word"}]}
    )
    assert len(result) == 1
    f = result[0]
    assert "word" not in f.evidence
    assert digest[:16] in f.evidence
    assert f.severity == "medium"


def test_results_to_findings_dispatch_and_errors() -> None:
    assert results_to_findings("unknown-module", {"anything": 1}) == []
    # malformed input must not raise
    assert results_to_findings("scan", {"ports": "not-a-list"}) == []


# -- persistence ----------------------------------------------------------------


@pytest.fixture()
def db(tmp_path):
    """A disposable file-backed sqlite database."""
    url = f"sqlite:///{(tmp_path / 'findings.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


def test_save_and_load_roundtrip(db) -> None:
    data = [
        F.Finding(module="scan", category="port", title="web", target="h1", port=80, severity="medium"),
        F.Finding(module="webapp", category="web-vuln", title="xss", target="h1", severity="high"),
        F.Finding(module="recon", category="technology", title="nginx", target="h2"),
    ]
    assert F.save_findings(data) == 3

    loaded = F.load_findings(module="scan")
    assert len(loaded) == 1 and loaded[0].title == "web" and loaded[0].port == 80

    high = F.load_findings(severity="high")
    assert len(high) == 1 and high[0].module == "webapp"

    on_h1 = F.load_findings(target="h1")
    assert len(on_h1) == 2

    everything = F.load_findings()
    assert len(everything) == 3
    assert all(isinstance(f, F.Finding) for f in everything)


def test_persist_results_no_persist(db) -> None:
    assert persist_results("scan", {"ports": []}, persist=False) == 0
    assert F.load_findings() == []


def test_load_initialises_db_when_missing() -> None:
    # With no engine initialised, load_findings must auto-init (default DB)
    # and behave gracefully rather than raising.
    dispose_engine()
    loaded = F.load_findings()
    assert isinstance(loaded, list)
    dispose_engine()
