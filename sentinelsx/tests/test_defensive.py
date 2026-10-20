"""Unit tests for the defensive module."""

import sys

import pytest

from sentinelsx.modules.defensive import (
    DefensiveManager,
    analyze_log,
    detect_web_attacks,
)
from sentinelsx.modules.defensive.hardening import check_ssh_password_auth
from sentinelsx.modules.defensive.incident_response import IncidentManager
from sentinelsx.modules.defensive.vuln_assessment import assess


def test_sqli_detection():
    hits = detect_web_attacks("' OR 1=1 --")
    assert any(h["attack"] == "SQLi" for h in hits)
    assert DefensiveManager().is_sqli("' OR 1=1 --")
    assert not DefensiveManager().is_sqli("username=alice&password=x")


def test_xss_detection():
    hits = detect_web_attacks("<script>alert(1)</script>")
    assert any(h["attack"] == "XSS" for h in hits)
    assert DefensiveManager().is_xss("<img src=x onerror=alert(1)>")


def test_log_analysis_failed_logins():
    entries = [{"user": "alice", "action": "auth.login_failed"}] * 7
    result = analyze_log(entries)
    assert result["failed_logins"] == 7
    assert any(
        a["reason"].startswith("more than 5 failed logins") for a in result["alerts"]
    )


def test_log_analysis_suspicious_ua():
    entries = [
        {"user": "bob", "action": "scan.start", "details": "User-Agent: sqlmap/1.7"}
    ]
    result = analyze_log(entries)
    assert any("SQLMap" in a["reason"] for a in result["alerts"])


def test_vuln_assessment_from_scan():
    scan = {
        "target": "10.0.0.1",
        "hosts": [
            {
                "address": "10.0.0.1",
                "ports": [
                    {"port": 23, "state": "open", "service": "telnet", "banner": ""},
                    {"port": 443, "state": "open", "service": "https", "banner": ""},
                ],
            }
        ],
    }
    result = assess(scan)
    names = [f["name"] for f in result["findings"]]
    assert "Telnet Cleartext Service" in names
    assert result["summary"]["total"] >= 1


def test_vuln_assessment_banner_rule():
    scan = {
        "target": "10.0.0.2",
        "hosts": [
            {
                "address": "10.0.0.2",
                "ports": [
                    {
                        "port": 80,
                        "state": "open",
                        "service": "http",
                        "banner": "HTTP/1.1 200 OK\r\nServer: Apache/2.4.49",
                    },
                ],
            }
        ],
    }
    result = assess(scan)
    names = [f["name"] for f in result["findings"]]
    assert any("Apache 2.4.49" in n for n in names)


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="Windows temp directory permission issue with tmp_path fixture",
)
def test_ssh_hardening_check(tmp_path):
    cfg = tmp_path / "sshd_config"
    cfg.write_text("PasswordAuthentication yes\n", encoding="utf-8")
    result = check_ssh_password_auth(str(cfg))
    assert result["status"] == "fail"
    cfg.write_text("PasswordAuthentication no\n", encoding="utf-8")
    assert check_ssh_password_auth(str(cfg))["status"] == "pass"


def test_incident_lifecycle():
    manager = IncidentManager()
    incident = manager.log_incident("Suspected SQLi", "' OR 1=1 --", "high")
    assert incident.phase == "detection"
    manager.advance_phase(incident.id, "containment")
    assert manager.get_incident(incident.id).phase == "containment"
    manager.close_incident(incident.id)
    assert manager.get_incident(incident.id).status == "closed"
    assert len(manager.list_incidents()) == 1
