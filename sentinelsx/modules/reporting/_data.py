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
        ``summary`` carries totals by severity. An ``inventory`` key is added
        only when the input supplies an asset-inventory summary.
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
    # A findings-database report supplies provenance (filters applied, how many
    # dismissed findings were excluded); keep those next to the normalised meta
    # without letting a file forge generated_at/version.
    supplied_meta = data.get("meta")
    if isinstance(supplied_meta, dict):
        for key in ("title", "filters", "excluded_triaged", "source"):
            if supplied_meta.get(key) not in (None, ""):
                report["meta"][key] = supplied_meta[key]
        if not report["meta"]["target"] and supplied_meta.get("target"):
            report["meta"]["target"] = supplied_meta["target"]

    if isinstance(scan, dict) and ("hosts" in scan or "ports" in scan):
        report["scan"] = scan
    report["findings"] = [
        _normalise_finding(item)
        for item in (
            data.get("findings") or (data.get("assessment") or {}).get("findings", [])
        )
    ]
    report["hardening"] = list(
        data.get("hardening") or (data.get("hardening") or {}).get("checks", []) or []
    )
    inventory = data.get("inventory")
    if isinstance(inventory, dict) and "coverage" in inventory:
        # Optional asset-inventory section (``report --from-db --inventory``).
        # Only the summary is accepted here; host metadata lives in the DB.
        report["inventory"] = inventory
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


def _normalise_finding(item: Any) -> dict[str, Any]:
    """Bring a finding into the canonical report shape.

    The report layer is fed by several dialects: the canonical
    :class:`~sentinelsx.core.findings.Finding` (``title``/``target``/...), the
    defensive dialect (``name``/``host``/``description``) and the raw web
    module dicts (``type``/``url``/``evidence``).  Everything is mapped onto
    one shape so the templates never render an empty column.
    """
    if not isinstance(item, dict):
        return {"severity": "info", "title": str(item)}
    title = (
        item.get("title")
        or item.get("name")
        or item.get("type")
        or item.get("finding")
        or "untitled finding"
    )
    target = item.get("target") or item.get("host") or item.get("url") or ""
    evidence = (
        item.get("evidence")
        or item.get("description")
        or item.get("details")
        or ""
    )
    cvss = item.get("cvss")
    if not isinstance(cvss, (int, float)):
        cvss = None
    return {
        "severity": str(item.get("severity", "info")).lower(),
        "title": str(title),
        "target": str(target),
        "port": item.get("port") if isinstance(item.get("port"), int) else None,
        "cvss": float(cvss) if cvss is not None else None,
        "cvss_vector": item.get("cvss_vector") or "",
        "cvss_source": item.get("cvss_source") or "none",
        "confidence": item.get("confidence") or "",
        "status": item.get("status") or "new",
        "module": item.get("module") or "",
        "category": item.get("category") or "",
        "tags": item.get("tags") or [],
        "evidence": str(evidence),
        "remediation": str(item.get("remediation") or ""),
        # provenance: lets a report row be traced back to the findings table
        "id": item.get("id") or "",
        "fingerprint": item.get("fingerprint") or "",
    }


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
