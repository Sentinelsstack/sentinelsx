"""SARIF 2.1.0 export for SentinelsX findings.

Produces the JSON shape GitHub Advanced Security, GitLab and other static
analysis dashboards consume (:class:`sentinelsx.cli.commands.ci_cmd` uses
this for ``--format sarif``).
"""

from __future__ import annotations

from typing import Any

from .findings import TRIAGED_AWAY, Finding, normalise_severity

#: SARIF result level per canonical severity.
_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

#: Short rule descriptions per finding category.
_CATEGORY_HELP = {
    "port": "Open network port",
    "host": "Host/OS identification",
    "service-script": "Service probe output of interest",
    "web-vuln": "Web application vulnerability",
    "vulnerability": "Configuration vulnerability",
    "credential": "Valid credentials discovered",
    "hash-cracked": "Password-hash risk",
    "cve": "Known vulnerability in a detected service/version",
    "zone-transfer": "DNS zone transfer allowed",
    "technology": "Detected technology (informational)",
}


def build_sarif(findings: list[Finding], tool: str = "SentinelsX") -> dict[str, Any]:
    """Return a SARIF-serialisable dict covering *findings*.

    Fidelity notes:

    * ``security-severity`` is only emitted when the finding carries a real
      CVSS score (Rule: a made-up score is worse than none) - dashboards fall
      back to the SARIF ``level`` otherwise.
    * triage state, confidence, CWE and tags travel in ``properties``; a
      finding an operator triaged away is emitted with a SARIF
      ``suppression`` so it does not re-open an alert.
    """
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        category = finding.category or "finding"
        rule_id = f"{finding.module}/{category}"
        severity = normalise_severity(finding.severity)
        if rule_id not in rules:
            rule: dict[str, Any] = {
                "id": rule_id,
                "name": category,
                "shortDescription": {
                    "text": _CATEGORY_HELP.get(
                        category, category.replace("-", " ").title()
                    )
                },
                "help": {
                    "text": (
                        f"Produced by the {finding.module} module; "
                        "see the SentinelsX user guide."
                    )
                },
                "defaultConfiguration": {"level": _LEVELS[severity]},
                "properties": {},
            }
            if finding.references:
                rule["helpUri"] = finding.references[0]
            rules[rule_id] = rule
        rule = rules[rule_id]
        if finding.cvss is not None:
            previous = rule["properties"].get("security-severity")
            if previous is None or finding.cvss > float(previous):
                rule["properties"]["security-severity"] = f"{finding.cvss:.1f}"

        location_uri = finding.target or "in-memory"
        result: dict[str, Any] = {
            "ruleId": rule_id,
            "level": _LEVELS[severity],
            "message": {
                "text": finding.title
                + (f" (port {finding.port})" if finding.port is not None else "")
            },
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": location_uri}
                    },
                    "logicalLocations": [{"name": location_uri}],
                }
            ],
            "partialFingerprints": {"sentinelsxFingerprint/v1": finding.fingerprint},
            "properties": {
                "severity": severity,
                "module": finding.module,
                "category": category,
                "confidence": finding.confidence,
                "status": finding.status,
                "cvss": finding.cvss,
                "cvssVector": finding.cvss_vector,
                "cvssSource": finding.cvss_source,
                "cwe": list(finding.cwe or []),
                "tags": list(finding.tags or []),
                "references": list(finding.references or []),
                "assignee": finding.assignee,
                "port": finding.port,
                "evidence": finding.evidence,
                "discoveredAt": finding.discovered_at,
                "fingerprint": finding.fingerprint,
            },
        }
        if finding.status in TRIAGED_AWAY:
            result["suppressions"] = [
                {
                    "kind": "external",
                    "status": "accepted",
                    "justification": f"triaged as {finding.status}",
                }
            ]
        # a rule's worst level drives the dashboard badge
        if result["level"] == "error":
            rule["defaultConfiguration"]["level"] = "error"
        if finding.remediation:
            result["fixes"] = [{"description": {"text": finding.remediation}}]
        results.append(result)

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": tool,
                        "informationUri": "https://github.com/sentinelsx/sentinelsx",
                        "rules": sorted(rules.values(), key=lambda r: r["id"]),
                    }
                },
                "results": results,
            }
        ],
    }
