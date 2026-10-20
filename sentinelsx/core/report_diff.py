"""File-based report diffing (Phase 5).

Complements :mod:`sentinelsx.core.diffing` (which compares persisted scan
runs of one target): :func:`diff_reports` compares two arbitrary report
inputs (scan JSON files, assessment JSONs, combined dicts) at the normalised
report level:

* **hosts / services** - addresses gained or removed, ports opened or
  closed;
* **findings** - added / resolved by fingerprint, with severity changes on
  still-present findings reported as *changed*;
* **summary** - per-severity deltas.

Both sides are normalised through
:func:`sentinelsx.modules.reporting._data.normalize`, so any accepted report
shape works (the two files need not use identical layouts).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ..modules.reporting._data import normalize


@dataclass
class ReportDiff:
    """Outcome of comparing two report files."""

    old_meta: dict[str, Any] = field(default_factory=dict)
    new_meta: dict[str, Any] = field(default_factory=dict)
    added_hosts: list[str] = field(default_factory=list)
    removed_hosts: list[str] = field(default_factory=list)
    opened_ports: list[tuple[str, int]] = field(default_factory=list)
    closed_ports: list[tuple[str, int]] = field(default_factory=list)
    added_findings: list[dict[str, Any]] = field(default_factory=list)
    resolved_findings: list[dict[str, Any]] = field(default_factory=list)
    changed_findings: list[dict[str, Any]] = field(default_factory=list)
    severity_delta: dict[str, int] = field(default_factory=dict)

    def stats(self) -> dict[str, Any]:
        """JSON-serialisable summary (CLI / GUI)."""
        return {
            "old_meta": self.old_meta,
            "new_meta": self.new_meta,
            "added_hosts": self.added_hosts,
            "removed_hosts": self.removed_hosts,
            "opened_ports": [{"host": h, "port": p} for h, p in self.opened_ports],
            "closed_ports": [{"host": h, "port": p} for h, p in self.closed_ports],
            "added_findings": self.added_findings,
            "resolved_findings": self.resolved_findings,
            "changed_findings": self.changed_findings,
            "severity_delta": self.severity_delta,
        }

    def total_changes(self) -> int:
        """Total counts across every category (for gating)."""
        return (
            len(self.added_hosts)
            + len(self.removed_hosts)
            + len(self.opened_ports)
            + len(self.closed_ports)
            + len(self.added_findings)
            + len(self.resolved_findings)
            + len(self.changed_findings)
        )


def diff_reports(old_data: Any, new_data: Any) -> ReportDiff:
    """Diff two report inputs (any shape :func:`normalize` accepts)."""
    old = normalize(old_data)
    new = normalize(new_data)

    result = ReportDiff(
        old_meta={"target": old["meta"].get("target")},
        new_meta={"target": new["meta"].get("target")},
    )

    # -- hosts ---------------------------------------------------------------
    old_hosts = _host_map(old)
    new_hosts = _host_map(new)
    result.added_hosts = sorted(new_hosts.keys() - old_hosts.keys())
    result.removed_hosts = sorted(old_hosts.keys() - new_hosts.keys())

    # -- ports (hosts present on both sides) ---------------------------------
    for addr in sorted(old_hosts.keys() & new_hosts.keys()):
        old_ports = {int(p["port"]) for p in old_hosts[addr]}
        new_ports = {int(p["port"]) for p in new_hosts[addr]}
        result.opened_ports.extend((addr, p) for p in sorted(new_ports - old_ports))
        result.closed_ports.extend((addr, p) for p in sorted(old_ports - new_ports))

    # -- findings ------------------------------------------------------------
    old_findings = {f["fingerprint"]: f for f in _with_fingerprints(old["findings"])}
    new_findings = {f["fingerprint"]: f for f in _with_fingerprints(new["findings"])}
    for fp, f in new_findings.items():
        if fp not in old_findings:
            result.added_findings.append(f)
        elif f.get("severity") != old_findings[fp].get("severity"):
            result.changed_findings.append(
                {
                    "finding": f.get("title") or f.get("name"),
                    "host": f.get("host") or f.get("target"),
                    "old_severity": old_findings[fp].get("severity"),
                    "new_severity": f.get("severity"),
                }
            )
    for fp, f in old_findings.items():
        if fp not in new_findings:
            result.resolved_findings.append(f)

    # -- severity summary delta ----------------------------------------------
    severities = ("info", "low", "medium", "high", "critical")
    old_counts = old["summary"].get("by_severity", {})
    new_counts = new["summary"].get("by_severity", {})
    result.severity_delta = {
        sev: int(new_counts.get(sev, 0)) - int(old_counts.get(sev, 0))
        for sev in severities
        if int(new_counts.get(sev, 0)) != int(old_counts.get(sev, 0))
    }
    return result


def _host_map(report: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """``address -> port entry dicts`` from the normalised report scan."""
    hosts: dict[str, list[dict[str, Any]]] = {}
    for host in report.get("scan", {}).get("hosts") or []:
        if isinstance(host, dict) and host.get("address"):
            hosts[str(host["address"])] = [
                p for p in (host.get("ports") or []) if isinstance(p, dict) and "port" in p
            ]
    return hosts


def _with_fingerprints(findings: list) -> list[dict[str, Any]]:
    """Findings as dicts with a stable ``(title, host, port)`` fingerprint."""
    mapped: list[dict[str, Any]] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        title = str(f.get("title") or f.get("name") or "")
        host = str(f.get("host") or f.get("target") or "")
        port = f.get("port")
        mapped.append({**f, "fingerprint": (title, host, port)})
    return mapped


__all__ = ["ReportDiff", "diff_reports"]
