"""Asset coverage, risk rollups and per-target drill-down (Batch 14).

The inventory in :mod:`sentinelsx.core.targets` answers "what do I own?".
This module answers the next two questions:

* **How well is it covered?** - :func:`inventory_summary` aggregates every
  target, the findings linked to them and the parts of the findings table that
  are *not* represented in the inventory.
* **What happened to one asset?** - :func:`target_profile` returns the row plus
  the exact findings, runs and schedules for that host, without relying on
  prefix matching.

Risk scores are deliberately simple and documented so they can be compared
between reports: open findings are weighted by severity (critical 10, high 5,
medium 2, low 1, info 0) and the sum is multiplied by the asset criticality
(info/low 1, medium 2, high 3, critical 5).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func

from . import database
from .database import FindingRecord
from .findings import SEVERITIES, load_findings
from .runs import list_runs
from .targets import (
    OPEN_FINDING_STATUSES,
    TARGET_STATUSES,
    get_target,
    list_targets,
)
from .workflows import list_schedules

#: Weight of one open finding, before the asset-criticality multiplier.
SEVERITY_RISK = {
    "critical": 10,
    "high": 5,
    "medium": 2,
    "low": 1,
    "info": 0,
}

#: How much an asset's business criticality amplifies its finding risk.
CRITICALITY_MULTIPLIER = {
    "info": 1,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 5,
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _session() -> Any:
    if database.SessionLocal is None:
        database.init_db()
    return database.get_session()


def risk_score(open_by_severity: dict[str, int], criticality: str) -> int:
    """Return the weighted risk score for one asset.

    Only *open* findings contribute.  The score is stable across runs and is
    intentionally not normalised, so a critical finding on a critical asset
    (10 x 5 = 50) always outranks a low finding on a low asset (1 x 1 = 1).
    """
    base = sum(
        int(open_by_severity.get(severity, 0)) * weight
        for severity, weight in SEVERITY_RISK.items()
    )
    return base * CRITICALITY_MULTIPLIER.get(criticality, 1)


def _finding_totals() -> dict[str, Any]:
    """Aggregate the whole findings table (including unknown hosts)."""
    session = _session()
    try:
        rows = (
            session.query(
                FindingRecord.severity,
                FindingRecord.status,
                func.count(),
            )
            .group_by(FindingRecord.severity, FindingRecord.status)
            .all()
        )
        all_targets = [
            str(host)
            for (host,) in session.query(FindingRecord.target).distinct().all()
            if host
        ]
    finally:
        session.close()

    total = 0
    open_total = 0
    by_severity = {severity: 0 for severity in SEVERITIES}
    open_by_severity = {severity: 0 for severity in SEVERITIES}
    for severity, status, count in rows:
        amount = int(count or 0)
        total += amount
        if severity in by_severity:
            by_severity[severity] += amount
        if (status or "new") in OPEN_FINDING_STATUSES:
            open_total += amount
            if severity in open_by_severity:
                open_by_severity[severity] += amount
    return {
        "total": total,
        "open": open_total,
        "by_severity": by_severity,
        "open_by_severity": open_by_severity,
        "targets": sorted(set(all_targets)),
    }


def inventory_summary() -> dict[str, Any]:
    """Return coverage, finding totals and the riskiest inventory targets.

    The result is JSON-friendly and shared by ``sentinelsx targets summary``,
    ``GET /api/v1/targets/summary`` and the optional inventory section of a
    database-backed report.
    """
    rows = list_targets(limit=100000)
    total = len(rows)
    by_status = {status: 0 for status in TARGET_STATUSES}
    by_criticality = {severity: 0 for severity in SEVERITIES}
    scanned = 0
    never_scanned_active = 0
    targets_with_open = 0

    ranked: list[dict[str, Any]] = []
    for row in rows:
        by_status[row["status"]] = by_status.get(row["status"], 0) + 1
        by_criticality[row["criticality"]] = (
            by_criticality.get(row["criticality"], 0) + 1
        )
        stats = row["stats"]
        runs = int(stats["runs"]["total"])
        if runs:
            scanned += 1
        elif row["status"] == "active":
            never_scanned_active += 1
        open_findings = int(stats["findings"]["open"])
        if open_findings:
            targets_with_open += 1
        open_sev = stats["findings"]["open_by_severity"]
        score = risk_score(open_sev, row["criticality"])
        ranked.append(
            {
                "id": row["id"],
                "host": row["host"],
                "name": row["name"],
                "status": row["status"],
                "criticality": row["criticality"],
                "owner": row["owner"],
                "open": open_findings,
                "critical": int(open_sev.get("critical", 0)),
                "high": int(open_sev.get("high", 0)),
                "risk_score": score,
                "last_run_at": stats["runs"]["last_run_at"],
            }
        )
    ranked.sort(key=lambda item: (-item["risk_score"], -item["open"], item["host"]))

    findings = _finding_totals()
    inventory_hosts = {row["host"] for row in rows}
    unmatched = [host for host in findings["targets"] if host not in inventory_hosts]

    return {
        "generated_at": _now_iso(),
        "targets": {
            "total": total,
            "by_status": by_status,
            "by_criticality": by_criticality,
        },
        "coverage": {
            "scanned": scanned,
            "never_scanned": total - scanned,
            "never_scanned_active": never_scanned_active,
            "percent_scanned": round((scanned / total) * 100, 1) if total else 0.0,
        },
        "findings": {
            "total": findings["total"],
            "open": findings["open"],
            "by_severity": findings["by_severity"],
            "open_by_severity": findings["open_by_severity"],
            "targets_with_open": targets_with_open,
            "unknown_targets": len(unmatched),
            "unknown_target_hosts": unmatched[:50],
        },
        "top_targets": ranked[:10],
    }


def target_profile(
    target_id: int,
    *,
    finding_limit: int = 200,
    run_limit: int = 100,
) -> dict[str, Any] | None:
    """Return one inventory row plus its exact findings, runs and schedules.

    Prefix matching is deliberately avoided: an asset detail view must not mix
    ``app.example.com`` with ``app.example.com.evil``.  Missing ids return
    ``None`` so callers can render a 404.
    """
    target = get_target(int(target_id))
    if target is None:
        return None
    host = str(target["host"])

    all_findings = load_findings(target=host, limit=None)
    findings = [f for f in all_findings if str(f.target or "") == host]
    runs = list_runs(target=host, limit=500, exact_target=True)
    schedules = [row for row in list_schedules() if row["target"] == host]
    open_by_severity = target["stats"]["findings"]["open_by_severity"]

    return {
        "target": target,
        "risk_score": risk_score(open_by_severity, str(target["criticality"])),
        "findings": [f.to_dict() for f in findings[: max(0, int(finding_limit))]],
        "runs": runs[: max(0, int(run_limit))],
        "schedules": schedules,
    }


__all__ = [
    "CRITICALITY_MULTIPLIER",
    "SEVERITY_RISK",
    "inventory_summary",
    "risk_score",
    "target_profile",
]
