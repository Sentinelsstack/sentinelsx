"""Tests for SARIF export fidelity (real CVSS, triage state, metadata)."""

from __future__ import annotations

from typing import Any

from sentinelsx.core.findings import Finding
from sentinelsx.core.sarif import build_sarif

VECTOR = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"


def _finding(**kw: Any) -> Finding:
    data: dict[str, Any] = {
        "module": "webapp",
        "category": "web-vuln",
        "title": "test issue",
        "severity": "high",
        "target": "https://app.test",
    }
    data.update(kw)
    return Finding(**data)


def _run(findings: list[Finding]) -> dict:
    return build_sarif(findings)["runs"][0]


def test_security_severity_uses_the_real_cvss() -> None:
    run = _run([_finding(cvss=9.8, cvss_vector=VECTOR, cvss_source="computed")])
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "9.8"
    result = run["results"][0]
    assert result["properties"]["cvss"] == 9.8
    assert result["properties"]["cvssVector"] == VECTOR
    assert result["properties"]["cvssSource"] == "computed"


def test_no_security_severity_without_a_score() -> None:
    """A severity without a measured CVSS must not become a made-up score."""
    run = _run([_finding(cvss=None, severity="critical")])
    rule = run["tool"]["driver"]["rules"][0]
    assert "security-severity" not in rule["properties"]
    assert run["results"][0]["level"] == "error"
    assert run["results"][0]["properties"]["cvss"] is None
    assert run["results"][0]["properties"]["cvssSource"] == "none"


def test_rule_takes_the_worst_score_of_its_findings() -> None:
    mild = _finding(title="mild", cvss=4.3, cvss_vector=VECTOR, cvss_source="computed")
    worse = _finding(title="worse", cvss=8.1, cvss_vector=VECTOR, cvss_source="computed")
    run = _run([mild, worse])
    assert len(run["tool"]["driver"]["rules"]) == 1
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["properties"]["security-severity"] == "8.1"


def test_triage_metadata_travels_with_the_result() -> None:
    finding = _finding(
        status="confirmed",
        confidence="confirmed",
        tags=["owasp:a03", "external"],
        cwe=["CWE-79"],
        references=["https://cwe.mitre.org/data/definitions/79.html"],
        assignee="alice",
    )
    run = _run([finding])
    props = run["results"][0]["properties"]
    assert props["status"] == "confirmed"
    assert props["confidence"] == "confirmed"
    assert props["tags"] == ["owasp:a03", "external"]
    assert props["cwe"] == ["CWE-79"]
    assert props["assignee"] == "alice"
    assert run["tool"]["driver"]["rules"][0]["helpUri"].startswith("https://cwe")


def test_triaged_away_findings_are_suppressed() -> None:
    run = _run([_finding(status="false_positive", title="not a bug")])
    result = run["results"][0]
    assert result["suppressions"][0]["kind"] == "external"
    assert result["suppressions"][0]["status"] == "accepted"
    assert "false_positive" in result["suppressions"][0]["justification"]


def test_active_findings_have_no_suppression() -> None:
    run = _run([_finding(status="new")])
    assert "suppressions" not in run["results"][0]


def test_levels_and_fingerprints_still_present() -> None:
    findings = [_finding(severity="critical"), _finding(severity="low", title="low")]
    run = _run(findings)
    levels = {r["properties"]["severity"]: r["level"] for r in run["results"]}
    assert levels["critical"] == "error"
    assert levels["low"] == "note"
    for result, finding in zip(run["results"], findings):
        assert result["partialFingerprints"]["sentinelsxFingerprint/v1"] == finding.fingerprint
