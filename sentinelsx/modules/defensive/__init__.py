"""Defensive security facade for SentinelsX.

The :class:`DefensiveManager` combines vulnerability assessment
(:mod:`sentinelsx.modules.defensive.vuln_assessment`), threat detection
(:mod:`sentinelsx.modules.defensive.threat_detection`), hardening checks
(:mod:`sentinelsx.modules.defensive.hardening`) and incident response
(:mod:`sentinelsx.modules.defensive.incident_response`) behind one interface.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Any

from .hardening import (
    check_open_ports,
    check_password_policy,
    check_ssh_password_auth,
    run_checks,
)
from .incident_response import (
    PHASE_GUIDANCE,
    PHASES,
    Incident,
    IncidentManager,
)
from .threat_detection import analyze_log, detect_sqli, detect_web_attacks, detect_xss
from .vuln_assessment import assess


class DefensiveManager:
    """High-level interface to the defensive capabilities.

    Example::

        dm = DefensiveManager()
        findings = dm.assess(scan_result)
        alerts = dm.analyze_log(log_entries)
        report = dm.harden(scan_result)
        incident = dm.log_incident("Suspected SQLi", "...")
    """

    def __init__(self, persist_incidents: bool = False) -> None:
        self.incidents = IncidentManager(persist=persist_incidents)

    # -- vulnerability assessment ------------------------------------------

    def assess(self, scan_result: str | dict | Any) -> dict[str, Any]:
        """Assess a scan result and return severity-sorted findings."""
        return assess(scan_result)

    # -- threat detection --------------------------------------------------

    def analyze_log(self, entries: Sequence[dict | str]) -> dict[str, Any]:
        """Review log entries for intrusion indicators."""
        return analyze_log(entries)

    def detect_web_attacks(self, data: str | bytes) -> list[dict[str, Any]]:
        """Flag web-attack patterns (SQLi, XSS, command injection, traversal)."""
        return detect_web_attacks(data)

    def is_sqli(self, data: str | bytes) -> bool:
        return detect_sqli(data)

    def is_xss(self, data: str | bytes) -> bool:
        return detect_xss(data)

    # -- hardening ---------------------------------------------------------

    def harden(self, scan_result: Any = None) -> dict[str, Any]:
        """Run all hardening checks (optionally reviewing a scan result)."""
        return run_checks(scan_result)

    # -- incident response -------------------------------------------------

    def log_incident(
        self,
        title: str,
        description: str = "",
        severity: str = "medium",
        user: str = "operator",
    ) -> Incident:
        """Create an incident and start the IR lifecycle."""
        return self.incidents.log_incident(title, description, severity, user)

    def advance_incident(self, incident_id: int, phase: str) -> Incident:
        return self.incidents.advance_phase(incident_id, phase)

    def close_incident(self, incident_id: int) -> Incident:
        return self.incidents.close_incident(incident_id)

    def list_incidents(self) -> list[dict[str, Any]]:
        return self.incidents.list_incidents()

    def phase_guidance(self, phase: str) -> list:
        return self.incidents.guidance(phase)


__all__ = [
    "PHASES",
    "PHASE_GUIDANCE",
    "DefensiveManager",
    "Incident",
    "IncidentManager",
    "analyze_log",
    "assess",
    "check_open_ports",
    "check_password_policy",
    "check_ssh_password_auth",
    "detect_web_attacks",
    "run_checks",
]
