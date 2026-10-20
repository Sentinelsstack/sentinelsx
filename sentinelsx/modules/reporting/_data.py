"""Normalisation of report inputs.

:func:`normalize` converts the many accepted input shapes (a raw scan result,
a defensive assessment, or a combined dict) into one canonical report
structure shared by the JSON/HTML/PDF generators.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any


def _version() -> str:
    """Return the package version (single source of truth)."""
    from ... import __version__

    return __version__


def normalize(data: str | dict | Any) -> dict[str, Any]:
    """Build the canonical report dict from *data*.

    Accepted shapes:
        * A ``ScanResult`` (network module) or its ``as_dict()`` output.
        * A defensive assessment result (``{"findings", "summary"}``).
        * A combined dict with ``scan`` / ``assessment`` / ``hardening`` keys.
        * A raw JSON string of any of the above.

    Returns:
        ``{"meta", "scan", "findings", "hardening", "summary"}`` where
        ``summary`` carries totals by severity.
    """
    data = _load(data)
    if not isinstance(data, dict):
        raise TypeError("report data must be a dict, ScanResult or JSON string")

    report: dict[str, Any] = {
        "meta": {
            "title": "SentinelsX Security Assessment Report",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "version": _version(),
        },
        "scan": {},
        "findings": [],
        "hardening": [],
        "summary": {"total": 0, "by_severity": {}},
    }

    scan_raw = data.get("scan")
    scan: dict[str, Any] = scan_raw if isinstance(scan_raw, dict) else data
    report["meta"]["target"] = (
        data.get("target")
        or scan.get("target")
        or (scan.get("hosts", [{}])[0].get("address", "") if scan.get("hosts") else "")
    )

    if isinstance(scan, dict) and ("hosts" in scan or "ports" in scan):
        report["scan"] = scan
    report["findings"] = list(
        data.get("findings") or (data.get("assessment") or {}).get("findings", [])
    )
    report["hardening"] = list(
        data.get("hardening") or (data.get("hardening") or {}).get("checks", []) or []
    )
    report["summary"] = _summarize(report["findings"])

    if report["scan"] or report["findings"] or data.get("traceroute") or data.get("recon"):
        from .topology import build_topology, to_mermaid

        graph = build_topology(
            {
                "target": report["meta"]["target"],
                "scan": report["scan"],
                "findings": report["findings"],
                "traceroute": data.get("traceroute") or scan.get("traceroute"),
                "recon": data.get("recon") or data,
            }
        )
        report["topology"] = graph
        report["topology_mermaid"] = to_mermaid(graph)
    return report


def _load(data: Any) -> Any:
    if isinstance(data, str):
        import json

        return json.loads(data)
    if hasattr(data, "as_dict"):
        return data.as_dict()
    return data


def _summarize(findings: list) -> dict[str, Any]:
    by_severity: dict[str, int] = {}
    for f in findings:
        sev = f.get("severity", "info")
        by_severity[sev] = by_severity.get(sev, 0) + 1
    return {"total": len(findings), "by_severity": by_severity}
