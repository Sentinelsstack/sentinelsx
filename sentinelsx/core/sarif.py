"""SARIF 2.1.0 export for SentinelsX findings.

Produces the JSON shape GitHub Advanced Security, GitLab and other static
analysis dashboards consume (:class:`sentinelsx.cli.commands.ci_cmd` uses
this for ``--format sarif``).
"""

from __future__ import annotations

from typing import Any

from .findings import Finding, normalise_severity

#: SARIF result level per canonical severity.
_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

#: GitHub security-severity percentage per canonical severity.
_SECURITY_PERCENTAGE = {
    "critical": 97.0,
    "high": 90.0,
    "medium": 60.0,
    "low": 25.0,
    "info": 1.0,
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
    """Return a SARIF-serialisable dict covering *findings*."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for finding in findings:
        category = finding.category or "finding"
        rule_id = f"{finding.module}/{category}"
        severity = normalise_severity(finding.severity)
        if rule_id not in rules:
            rules[rule_id] = {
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
                "properties": {
                    "security-severity": _SECURITY_PERCENTAGE[severity]
                },
            }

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
                "cvss": finding.cvss,
                "port": finding.port,
                "evidence": finding.evidence,
                "discoveredAt": finding.discovered_at,
                "fingerprint": finding.fingerprint,
            },
        }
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
