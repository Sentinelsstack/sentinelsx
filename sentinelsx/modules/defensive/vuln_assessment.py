"""Vulnerability assessment for the SentinelsX defensive module.

:func:`assess` takes a scan result (from the network scanner) and maps open
ports, services and banners to known weakness patterns with CVSS scores and
remediation guidance. Findings are severity-sorted so reports and the CLI can
surface the worst issues first.
"""

from __future__ import annotations

import json
import re
from typing import Any

#: Severity ordering used when sorting findings.
_SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

#: Port -> (finding name, severity, CVSS, description, remediation).
_PORT_RULES = {
    21: (
        "FTP Cleartext Service",
        "medium",
        5.3,
        "FTP transmits credentials and data in cleartext and often permits anonymous access.",
        "Disable FTP and use SFTP/FTPS; enforce strong credentials and disable anonymous login.",
    ),
    23: (
        "Telnet Cleartext Service",
        "high",
        7.5,
        "Telnet sends all traffic (including credentials) unencrypted and is frequently abused for lateral movement.",
        "Remove telnetd and require SSH with key-based authentication.",
    ),
    80: (
        "Plaintext HTTP",
        "medium",
        5.9,
        "Web service served over HTTP allows eavesdropping and session hijacking.",
        "Redirect all traffic to HTTPS; enforce HSTS.",
    ),
    1433: (
        "Microsoft SQL Server Exposed",
        "medium",
        5.5,
        "MSSQL reachable from the network increases the remote-attack surface.",
        "Restrict access to trusted hosts and use least-privilege accounts.",
    ),
    3306: (
        "MySQL Exposed",
        "medium",
        5.5,
        "MySQL reachable remotely without access control may permit unauthorised database access.",
        "Bind to loopback, firewall port 3306 and use strong credentials.",
    ),
    3389: (
        "RDP Exposed",
        "medium",
        6.5,
        "Remote Desktop reachable from the network is a top target for brute force and known exploits (BlueKeep, CVE-2019-0708).",
        "Limit RDP via VPN/firewall, enable NLA, lock out failed logins and patch fully.",
    ),
    5432: (
        "PostgreSQL Exposed",
        "medium",
        5.5,
        "PostgreSQL reachable remotely may allow unauthorised access.",
        "Restrict pg_hba.conf rules and firewall port 5432.",
    ),
    5900: (
        "VNC Unencrypted",
        "high",
        7.5,
        (
            "VNC commonly allows unauthenticated or weak-password access and "
            "traverses the network in cleartext."
        ),
        "Remove VNC or tunnel it over SSH with mandatory strong passwords.",
    ),
    6379: (
        "Redis Unauthenticated Access",
        "high",
        8.1,
        (
            "Redis exposed without authentication allows data theft and, in some "
            "configurations, remote code execution."
        ),
        "Require requirepass, bind to loopback and firewall port 6379.",
    ),
    9200: (
        "Elasticsearch Unsecured",
        "medium",
        6.5,
        "Elasticsearch accessible without authentication exposes sensitive indices.",
        "Enable security features (xpack.security), require TLS and restrict network exposure.",
    ),
    27017: (
        "MongoDB Unauthenticated",
        "high",
        8.1,
        "MongoDB exposed without authentication allows full database compromise.",
        "Enable MongoDB access control and restrict port 27017.",
    ),
}

#: Banner regex -> (finding name, severity, CVSS, description, remediation).
_BANNER_RULES = [
    (
        re.compile(r"apache/2\.4\.49(?:\.|[\r\n ]|$)", re.IGNORECASE),
        "Apache 2.4.49 Path Traversal / RCE",
        "critical",
        9.8,
        "Apache 2.4.49 contains a path traversal allowing arbitrary file read and CGI-based RCE (CVE-2021-41773).",
        "Upgrade to Apache >= 2.4.51 or apply the vendor patch immediately.",
    ),
    (
        re.compile(r"apache/2\.4\.50(?:\.|[\r\n ]|$)", re.IGNORECASE),
        "Apache 2.4.50 Path Traversal",
        "high",
        7.5,
        "Apache 2.4.50 still contains the unpatched traversal fix bypass (CVE-2021-42013).",
        "Upgrade to Apache >= 2.4.51.",
    ),
    (
        re.compile(r"OpenSSH[_-]([0-9]+\.([0-9]+)(p[0-9]+)?)"),
        "Outdated OpenSSH",
        "medium",
        5.9,
        "OpenSSH version may be affected by known cryptographic or authentication weaknesses.",
        "Upgrade OpenSSH and disable password authentication in favour of keys.",
    ),
    (
        re.compile(r"Server:.*IIS/7", re.IGNORECASE),
        "Legacy IIS Version",
        "high",
        7.5,
        "IIS 7 is end-of-life and contains multiple known remote vulnerabilities.",
        "Upgrade to a supported IIS version and patch fully.",
    ),
]


#: Vulnerability records created directly from scan options are prepended here.
def assess(scan_result: str | dict | Any) -> dict[str, Any]:
    """Assess a scan result for vulnerabilities.

    Args:
        scan_result: A ``ScanResult`` (or its ``as_dict()``/JSON form) from the
            network module. Hosts with their open ports, services and banners
            are inspected.

    Returns:
        ``{"findings": [...], "summary": {"total", "by_severity": {...}}}``
    """
    hosts = _extract_hosts(scan_result)
    findings: list[dict[str, Any]] = []

    for host in hosts:
        for port in host.get("ports", []):
            state = port.get("state", "")
            if state not in ("open", "unfiltered"):
                continue
            number = int(port.get("port", 0))
            banner = (port.get("banner") or "").lower()
            service = (port.get("service") or "").lower()

            if number in _PORT_RULES:
                findings.append(
                    _make_finding(
                        host["address"], number, service, *_PORT_RULES[number]
                    )
                )
            for pattern, name, sev, cvss, desc, rem in _BANNER_RULES:
                if pattern.search(banner):
                    findings.append(
                        _make_finding(
                            host["address"], number, service, name, sev, cvss, desc, rem
                        )
                    )

    findings.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(f["severity"], 0),
            -float(f.get("cvss", 0) or 0),
        ),
        reverse=True,
    )

    summary: dict[str, int] = {}
    for f in findings:
        summary[f["severity"]] = summary.get(f["severity"], 0) + 1
    return {
        "findings": findings,
        "summary": {"total": len(findings), "by_severity": summary},
    }


def _extract_hosts(scan_result: Any) -> list[dict]:
    """Normalise any accepted scan-result form into a list of host dicts."""
    if hasattr(scan_result, "as_dict"):
        data = scan_result.as_dict()
    elif isinstance(scan_result, str):
        data = json.loads(scan_result)
    elif isinstance(scan_result, dict):
        data = scan_result
    else:
        raise TypeError("scan_result must be a ScanResult, dict or JSON string")
    if "hosts" in data:
        return data["hosts"]
    # Raw native_scanner output has a single implicit host.
    if "ports" in data:
        return [{"address": data.get("target", ""), "ports": data["ports"]}]
    return []


def _make_finding(
    address: str,
    port: int,
    service: str,
    name: str,
    severity: str,
    cvss: float,
    description: str,
    remediation: str,
) -> dict[str, Any]:
    return {
        "host": address,
        "port": port,
        "service": service,
        "name": name,
        "severity": severity,
        "cvss": float(cvss),
        "description": description,
        "remediation": remediation,
    }


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    sample = {
        "target": "192.168.1.10",
        "hosts": [
            {
                "address": "192.168.1.10",
                "ports": [
                    {"port": 23, "state": "open", "service": "telnet", "banner": ""},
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
    import json as _json

    print(_json.dumps(assess(sample), indent=2))
