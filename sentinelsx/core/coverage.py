"""Asset coverage, risk rollups, freshness and per-asset trends.

The inventory in :mod:`sentinelsx.core.targets` answers "what do I own?".
This module answers the follow-up questions:

* **How well is it covered?** - :func:`inventory_summary` aggregates every
  target, the findings linked to them and the parts of the findings table that
  are *not* represented in the inventory.
* **What is overdue?** - :func:`stale_targets` returns the non-retired assets
  whose last run is older than a threshold (or that never ran), ordered by
  criticality and current risk.
* **What happened to one asset?** - :func:`target_profile` returns the row plus
  the exact findings, runs and schedules for that host, without relying on
  prefix matching.  :func:`target_trend` turns the run ledger into a
  chronological series with new/resolved finding counts, and
  :func:`target_changes` names the findings behind the latest change.
* **What changed across the estate?** - :func:`portfolio_drift` runs the
  per-asset comparison across the inventory and ranks the assets with the most
  urgent new findings.

Risk scores are deliberately simple and documented so they can be compared
between reports: open findings are weighted by severity (critical 10, high 5,
medium 2, low 1, info 0) and the sum is multiplied by the asset criticality
(info/low 1, medium 2, high 3, critical 5).

Freshness uses the asset's *last recorded run*: ``fresh`` up to 7 days,
``aging`` up to 30 days, ``stale`` beyond that, and ``never`` when the asset
has no run at all.  The thresholds are intentionally constants rather than
configuration so two installs interpret a report the same way.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import func

from . import database
from .database import FindingRecord
from .findings import SEVERITIES, SEVERITY_RANK, load_findings
from .runs import list_runs, parse_timestamp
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

#: A run within this many days counts as fresh coverage.
FRESHNESS_FRESH_DAYS = 7

#: A run within this many days counts as aging coverage; beyond is stale.
FRESHNESS_AGING_DAYS = 30

#: Freshness buckets, ordered from best to worst.
FRESHNESS_BUCKETS = ("fresh", "aging", "stale", "never")

#: Target statuses that are expected to be tested (retired assets are not).
SCANNABLE_STATUSES = ("active", "monitoring")


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _aware(value: datetime | None) -> datetime | None:
    """Return *value* with a UTC timezone (naive values are assumed UTC)."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value


def _now(value: datetime | None = None) -> datetime:
    return _aware(value) or datetime.now(timezone.utc)


def days_since(value: datetime | str | None, *, now: datetime | None = None) -> int | None:
    """Return whole days since *value*, or ``None`` when it is missing.

    Accepts a datetime or an ISO string (the shape used by the rollups).
    Future timestamps clamp to zero so clock skew never produces negative
    ages in reports.
    """
    parsed = value if isinstance(value, datetime) else parse_timestamp(value)
    parsed = _aware(parsed)
    if parsed is None:
        return None
    seconds = (_now(now) - parsed).total_seconds()
    return max(0, int(seconds // 86400))


def freshness_bucket(
    last_run_at: datetime | str | None,
    *,
    now: datetime | None = None,
    fresh_days: int = FRESHNESS_FRESH_DAYS,
    aging_days: int = FRESHNESS_AGING_DAYS,
) -> str:
    """Classify coverage freshness as fresh/aging/stale/never.

    Unparsable timestamps are treated as ``never`` (they cannot be trusted as
    evidence of a recent run).  The bucket is based on the last recorded run,
    not on the age of the newest finding.
    """
    age = days_since(last_run_at, now=now)
    if age is None:
        return "never"
    if age <= max(0, int(fresh_days)):
        return "fresh"
    if age <= max(0, int(aging_days)):
        return "aging"
    return "stale"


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
    current = _now()
    by_status = {status: 0 for status in TARGET_STATUSES}
    by_criticality = {severity: 0 for severity in SEVERITIES}
    freshness = {bucket: 0 for bucket in FRESHNESS_BUCKETS}
    scanned = 0
    never_scanned_active = 0
    needs_scan = 0
    targets_with_open = 0
    oldest_age: int | None = None

    ranked: list[dict[str, Any]] = []
    for row in rows:
        by_status[row["status"]] = by_status.get(row["status"], 0) + 1
        by_criticality[row["criticality"]] = (
            by_criticality.get(row["criticality"], 0) + 1
        )
        stats = row["stats"]
        runs = int(stats["runs"]["total"])
        last_run_at = stats["runs"]["last_run_at"]
        bucket = freshness_bucket(last_run_at, now=current)
        freshness[bucket] = freshness.get(bucket, 0) + 1
        age = days_since(last_run_at, now=current)
        if runs:
            scanned += 1
            if age is not None and (oldest_age is None or age > oldest_age):
                oldest_age = age
        elif row["status"] == "active":
            never_scanned_active += 1
        if row["status"] in SCANNABLE_STATUSES and bucket in ("stale", "never"):
            needs_scan += 1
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
                "last_run_at": last_run_at,
                "days_since_run": age,
                "freshness": bucket,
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
            "freshness": freshness,
            "needs_scan": needs_scan,
            "oldest_scan_days": oldest_age,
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


def stale_targets(
    *,
    days: int = FRESHNESS_AGING_DAYS,
    include_retired: bool = False,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    """Return assets whose coverage is older than *days* (or missing).

    Retired assets are excluded unless *include_retired* is set, because they
    are no longer expected to be tested.  Never-scanned assets are always
    included: they are the most urgent gap.  Rows are ordered by criticality,
    then current risk, then age (never-scanned first), then host.
    """
    if int(days) < 0:
        raise ValueError("days must be zero or greater")
    threshold = int(days)
    current = _now(now)
    rows = list_targets(limit=100000)
    due: list[dict[str, Any]] = []
    for row in rows:
        if row["status"] == "retired" and not include_retired:
            continue
        last_run_at = row["stats"]["runs"]["last_run_at"]
        age = days_since(last_run_at, now=current)
        if age is not None and age <= threshold:
            continue
        enriched = dict(row)
        enriched["days_since_run"] = age
        enriched["freshness"] = freshness_bucket(last_run_at, now=current)
        enriched["risk_score"] = risk_score(
            row["stats"]["findings"]["open_by_severity"], row["criticality"]
        )
        due.append(enriched)

    due.sort(
        key=lambda item: (
            -CRITICALITY_MULTIPLIER.get(str(item["criticality"]), 1),
            -int(item["risk_score"]),
            -(item["days_since_run"] if item["days_since_run"] is not None else 10**6),
            str(item["host"]),
        )
    )
    return due


def _run_finding_sets(
    run_ids: list[int],
) -> tuple[dict[int, dict[str, int]], dict[int, set[str]]]:
    """Return per-run severity counts and fingerprints for *run_ids*."""
    counts: dict[int, dict[str, int]] = {run_id: {} for run_id in run_ids}
    fingerprints: dict[int, set[str]] = {run_id: set() for run_id in run_ids}
    if not run_ids:
        return counts, fingerprints
    session = _session()
    try:
        severity_rows = (
            session.query(
                FindingRecord.run_id,
                FindingRecord.severity,
                func.count(),
            )
            .filter(FindingRecord.run_id.in_(run_ids))
            .group_by(FindingRecord.run_id, FindingRecord.severity)
            .all()
        )
        fingerprint_rows = (
            session.query(FindingRecord.run_id, FindingRecord.fingerprint)
            .filter(FindingRecord.run_id.in_(run_ids))
            .all()
        )
    finally:
        session.close()

    for run_id, severity, count in severity_rows:
        bucket = counts.get(int(run_id))
        if bucket is not None and severity in SEVERITIES:
            bucket[severity] = bucket.get(severity, 0) + int(count or 0)
    for run_id, fingerprint in fingerprint_rows:
        entry = fingerprints.get(int(run_id))
        if entry is not None and fingerprint:
            entry.add(str(fingerprint))
    return counts, fingerprints


def target_trend(
    target_id: int,
    *,
    limit: int = 20,
    now: datetime | None = None,
) -> dict[str, Any] | None:
    """Return a chronological finding trend for one inventory asset.

    Each entry is one run (oldest first, so charts read left to right) with
    the findings observed by that run, a severity breakdown and the number of
    fingerprints that are new or were resolved relative to the previous run in
    the window.  The first entry is treated as a baseline: everything in it is
    "new" and nothing is "resolved".  Only runs whose target matches the asset
    host exactly are considered.  Missing ids return ``None``.
    """
    target = get_target(int(target_id))
    if target is None:
        return None
    host = str(target["host"])
    window = max(1, min(int(limit), 200))
    newest = list_runs(target=host, limit=window, exact_target=True)
    counts, fingerprints = _run_finding_sets([int(run["id"]) for run in newest])

    entries: list[dict[str, Any]] = []
    previous: set[str] = set()
    for run in reversed(newest):
        run_id = int(run["id"])
        by_severity = {
            severity: int(counts.get(run_id, {}).get(severity, 0))
            for severity in SEVERITIES
        }
        current = fingerprints.get(run_id, set())
        entries.append(
            {
                "run_id": run_id,
                "module": run["module"],
                "status": run["status"],
                "started_at": run["started_at"],
                "finished_at": run["finished_at"],
                "findings": sum(by_severity.values()),
                "by_severity": by_severity,
                "new_findings": len(current - previous),
                "resolved_findings": len(previous - current),
            }
        )
        previous = current

    last_run_at = target["stats"]["runs"]["last_run_at"]
    summary: dict[str, Any] = {
        "run_count": len(entries),
        "first_run_at": entries[0]["started_at"] if entries else None,
        "last_run_at": last_run_at,
        "days_since_run": days_since(last_run_at, now=now),
        "freshness": freshness_bucket(last_run_at, now=now),
        "latest_findings": entries[-1]["findings"] if entries else 0,
        "peak_findings": max((entry["findings"] for entry in entries), default=0),
        "change": 0,
        "trend": "stable",
        "new_findings": entries[-1]["new_findings"] if entries else 0,
        "resolved_findings": entries[-1]["resolved_findings"] if entries else 0,
    }
    if len(entries) >= 2:
        change = entries[-1]["findings"] - entries[-2]["findings"]
        summary["change"] = change
        summary["trend"] = (
            "stable" if change == 0 else ("rising" if change > 0 else "falling")
        )

    return {
        "target": target,
        "freshness": summary["freshness"],
        "days_since_run": summary["days_since_run"],
        "summary": summary,
        "runs": entries,
    }


def _finding_summary(finding: Any) -> dict[str, Any]:
    """Return the compact, report-safe view used by the change feed."""
    return {
        "id": finding.id,
        "fingerprint": finding.fingerprint,
        "severity": finding.severity,
        "title": finding.title,
        "port": finding.port,
        "cvss": finding.cvss,
        "status": finding.status,
        "module": finding.module,
        "discovered_at": finding.discovered_at,
    }


def _severity_sort_key(finding: Any) -> tuple[int, str]:
    return (-SEVERITY_RANK.get(str(finding.severity), 0), str(finding.title))


def _severity_counts(items: list[Any]) -> dict[str, int]:
    counts = {severity: 0 for severity in SEVERITIES}
    for finding in items:
        severity = str(finding.severity)
        if severity in counts:
            counts[severity] += 1
    return counts


def _changes_for_target(
    target: dict[str, Any],
    *,
    limit: int = 100,
    build_lists: bool = True,
) -> dict[str, Any]:
    """Build the change feed for an already-loaded inventory row."""
    host = str(target["host"])
    cap = max(1, min(int(limit), 500))
    runs = list_runs(target=host, limit=2, exact_target=True)
    to_run = runs[0] if runs else None
    from_run = runs[1] if len(runs) > 1 else None

    current = load_findings(run_id=int(to_run["id"]), limit=None) if to_run else []
    previous = (
        load_findings(run_id=int(from_run["id"]), limit=None) if from_run else []
    )

    def by_key(items: list[Any]) -> dict[str, Any]:
        keyed: dict[str, Any] = {}
        for finding in items:
            key = str(finding.fingerprint or finding.id)
            keyed.setdefault(key, finding)
        return keyed

    current_map = by_key(current)
    previous_map = by_key(previous)
    new_items = [
        finding
        for key, finding in current_map.items()
        if key not in previous_map
    ]
    resolved_items = [
        finding
        for key, finding in previous_map.items()
        if key not in current_map
    ]
    if build_lists:
        new_items.sort(key=_severity_sort_key)
        resolved_items.sort(key=_severity_sort_key)

    return {
        "target": target,
        "from_run": from_run,
        "to_run": to_run,
        "summary": {
            "baseline": from_run is None,
            "new": len(new_items),
            "resolved": len(resolved_items),
            "unchanged": len(set(current_map) & set(previous_map)),
            "net": len(new_items) - len(resolved_items),
            "new_by_severity": _severity_counts(new_items),
            "resolved_by_severity": _severity_counts(resolved_items),
            "truncated": len(new_items) > cap or len(resolved_items) > cap,
        },
        "new": [_finding_summary(f) for f in new_items[:cap]] if build_lists else [],
        "resolved": (
            [_finding_summary(f) for f in resolved_items[:cap]] if build_lists else []
        ),
    }


def target_changes(
    target_id: int,
    *,
    limit: int = 100,
) -> dict[str, Any] | None:
    """Return named new/resolved findings between the two latest runs.

    The comparison uses finding fingerprints, so a run that re-observes an
    issue contributes it to ``unchanged``.  When only one run exists the
    newest run is a baseline and all of its findings are reported as new.
    Lists are sorted severity-first and capped at *limit* each; the summary
    keeps the full totals and a per-severity breakdown.  Missing ids return
    ``None``.
    """
    target = get_target(int(target_id))
    if target is None:
        return None
    return _changes_for_target(target, limit=limit)


def portfolio_drift(
    *,
    include_retired: bool = False,
    include_unchanged: bool = False,
    limit: int = 100,
) -> dict[str, Any]:
    """Rank assets by the findings that changed between their latest runs.

    Every non-retired asset with at least one run is compared against its
    previous run, reusing the exact-host rule of :func:`target_changes`.  By
    default only assets with new or resolved findings are listed; pass
    *include_unchanged* to audit every scanned asset.  Rows are ranked by new
    criticals, new highs, total new, current risk and host.  The list is capped
    at *limit* (maximum 500) while the summary keeps the whole-portfolio totals.
    """
    cap = max(1, min(int(limit), 500))
    rows = list_targets(limit=100000)
    considered = 0
    assets_with_runs = 0
    assets_changed = 0
    baseline_assets = 0
    total_new = 0
    total_resolved = 0
    total_unchanged = 0
    new_by_severity = {severity: 0 for severity in SEVERITIES}
    listed: list[dict[str, Any]] = []

    for row in rows:
        if row["status"] == "retired" and not include_retired:
            continue
        considered += 1
        changes = _changes_for_target(row, build_lists=False)
        if changes["to_run"] is None:
            continue
        assets_with_runs += 1
        summary = changes["summary"]
        if summary["baseline"]:
            baseline_assets += 1
        new_count = int(summary["new"])
        resolved_count = int(summary["resolved"])
        total_new += new_count
        total_resolved += resolved_count
        total_unchanged += int(summary["unchanged"])
        for severity, count in summary["new_by_severity"].items():
            new_by_severity[severity] += int(count)

        changed = bool(new_count or resolved_count)
        if changed:
            assets_changed += 1
        if not changed and not include_unchanged:
            continue
        listed.append(
            {
                "id": row["id"],
                "host": row["host"],
                "name": row["name"],
                "status": row["status"],
                "criticality": row["criticality"],
                "owner": row["owner"],
                "from_run": changes["from_run"],
                "to_run": changes["to_run"],
                "last_run_at": row["stats"]["runs"]["last_run_at"],
                "risk_score": risk_score(
                    row["stats"]["findings"]["open_by_severity"], row["criticality"]
                ),
                "baseline": summary["baseline"],
                "new": new_count,
                "resolved": resolved_count,
                "unchanged": int(summary["unchanged"]),
                "net": int(summary["net"]),
                "new_by_severity": summary["new_by_severity"],
                "resolved_by_severity": summary["resolved_by_severity"],
            }
        )

    listed.sort(
        key=lambda item: (
            -int(item["new_by_severity"].get("critical", 0)),
            -int(item["new_by_severity"].get("high", 0)),
            -int(item["new"]),
            -int(item["risk_score"]),
            str(item["host"]),
        )
    )

    return {
        "generated_at": _now_iso(),
        "summary": {
            "targets_considered": considered,
            "assets_with_runs": assets_with_runs,
            "assets_changed": assets_changed,
            "baseline_assets": baseline_assets,
            "new": total_new,
            "resolved": total_resolved,
            "unchanged": total_unchanged,
            "new_by_severity": new_by_severity,
            "truncated": len(listed) > cap,
            "include_retired": bool(include_retired),
            "include_unchanged": bool(include_unchanged),
        },
        "targets": listed[:cap],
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
        "freshness": freshness_bucket(target["stats"]["runs"]["last_run_at"]),
        "days_since_run": days_since(target["stats"]["runs"]["last_run_at"]),
        "findings": [f.to_dict() for f in findings[: max(0, int(finding_limit))]],
        "runs": runs[: max(0, int(run_limit))],
        "schedules": schedules,
    }


__all__ = [
    "CRITICALITY_MULTIPLIER",
    "FRESHNESS_AGING_DAYS",
    "FRESHNESS_BUCKETS",
    "FRESHNESS_FRESH_DAYS",
    "SCANNABLE_STATUSES",
    "SEVERITY_RISK",
    "days_since",
    "freshness_bucket",
    "inventory_summary",
    "portfolio_drift",
    "risk_score",
    "stale_targets",
    "target_changes",
    "target_profile",
    "target_trend",
]
