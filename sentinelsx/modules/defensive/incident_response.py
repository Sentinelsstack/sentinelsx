"""Incident-response management for the SentinelsX defensive module.

Provides the standard incident-response lifecycle (detection, containment,
eradication, recovery) with templated guidance per phase, plus an
:class:`IncidentManager` to log, track and close incidents. Incidents are
optionally persisted to the ``defensive_actions`` database table.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

#: Incident-response phases, in order.
PHASES = ("detection", "containment", "eradication", "recovery")

#: Templated guidance for each phase.
PHASE_GUIDANCE = {
    "detection": [
        "Preserve volatile evidence (memory, connections, running processes).",
        "Isolate the timeline: collect relevant logs and correlate alerts.",
        "Document the initial indicators of compromise (IOCs).",
        "Inform stakeholders and invoke the response plan.",
    ],
    "containment": [
        "Disconnect or segment affected systems to stop lateral movement.",
        "Block attacker infrastructure (IPs, domains, C2) in the firewall/DNS.",
        "Rotate credentials and revoke any attacker-controlled sessions.",
        "Take forensic copies of affected disks before cleanup.",
    ],
    "eradication": [
        "Remove malware, backdoors and persistence mechanisms.",
        "Patch the vulnerability that was exploited.",
        "Verify no alternate access paths remain (check accounts, services).",
        "Reimage highly compromised hosts where warranted.",
    ],
    "recovery": [
        "Restore systems from verified clean backups.",
        "Re-enable services with tightened configurations.",
        "Monitor restored systems for signs of re-infection.",
        "Validate normal business operations resume.",
    ],
}


@dataclass
class Incident:
    """A logged security incident."""

    title: str
    description: str
    severity: str = "medium"
    phase: str = "detection"
    status: str = "open"
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    updated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    id: int = 0  # Assigned by IncidentManager; 0 means not yet persisted

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "severity": self.severity,
            "phase": self.phase,
            "status": self.status,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }


class IncidentManager:
    """Logs and tracks incidents through the IR lifecycle.

    Example::

        mgr = IncidentManager()
        incident = mgr.log_incident("Suspected SQLi", "' OR 1=1 -- in login form")
        mgr.advance_phase(incident.id, "containment")
        mgr.close_incident(incident.id)
    """

    def __init__(self, persist: bool = False) -> None:
        self.persist = persist
        self._incidents: dict[int, Incident] = {}
        self._next_id = 1
        if persist:
            from ...core.database import init_db

            init_db()

    # -- lifecycle ---------------------------------------------------------

    def log_incident(
        self,
        title: str,
        description: str = "",
        severity: str = "medium",
        user: str = "operator",
    ) -> Incident:
        """Create a new incident at the *detection* phase.

        Args:
            title: Short incident name.
            description: Context and findings.
            severity: ``info``/``low``/``medium``/``high``/``critical``.
            user: Auditor attribution.

        Returns:
            The stored :class:`Incident`.
        """
        severity = (severity or "medium").strip().lower()
        if severity not in ("info", "low", "medium", "high", "critical"):
            raise ValueError(f"invalid severity: {severity!r}")
        incident = Incident(
            id=self._next_id,
            title=title,
            description=description,
            severity=severity,
            phase="detection",
        )
        self._incidents[incident.id] = incident
        self._next_id += 1
        self._persist_action("incident", incident, user)
        return incident

    def advance_phase(self, incident_id: int, phase: str) -> Incident:
        """Move an incident to a later lifecycle phase."""
        incident = self._get(incident_id)
        phase = (phase or "").strip().lower()
        if phase not in PHASES:
            raise ValueError(f"phase must be one of {PHASES}")
        incident.phase = phase
        incident.updated_at = datetime.now(timezone.utc).isoformat()
        return incident

    def close_incident(self, incident_id: int) -> Incident:
        """Mark an incident as closed (moves to the recovery phase)."""
        incident = self._get(incident_id)
        incident.status = "closed"
        incident.phase = "recovery"
        incident.updated_at = datetime.now(timezone.utc).isoformat()
        return incident

    def get_incident(self, incident_id: int) -> Incident | None:
        return self._incidents.get(incident_id)

    def list_incidents(self) -> list[dict[str, Any]]:
        return [
            i.to_dict()
            for i in sorted(self._incidents.values(), key=lambda i: i.id or 0)
        ]

    # -- helpers -----------------------------------------------------------

    def guidance(self, phase: str) -> list:
        """Return the templated steps for an IR phase."""
        phase = (phase or "").strip().lower()
        if phase not in PHASES:
            raise ValueError(f"phase must be one of {PHASES}")
        return list(PHASE_GUIDANCE[phase])

    def _get(self, incident_id: int) -> Incident:
        incident = self._incidents.get(incident_id)
        if incident is None:
            raise KeyError(f"no such incident: {incident_id}")
        return incident

    def _persist_action(self, action_type: str, incident: Incident, user: str) -> None:
        """Persist the incident to the defensive_actions table if enabled."""
        if not self.persist:
            return
        from ...core.database import DefensiveAction, get_session

        session = get_session()
        try:
            session.add(
                DefensiveAction(
                    action_type=action_type,
                    description=f"[{incident.severity}] {incident.title}: "
                    f"{incident.description}",
                    status="open",
                )
            )
            session.commit()
        finally:
            session.close()


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    mgr = IncidentManager()
    inc = mgr.log_incident(
        "Suspected SQLi", "' OR 1=1 -- observed in login form", "high"
    )
    mgr.advance_phase(inc.id, "containment")
    print("guidance:", mgr.guidance("containment"))
    print("incidents:", mgr.list_incidents())
    mgr.close_incident(inc.id)
    closed_inc = mgr.get_incident(inc.id)
    print("closed:", closed_inc.status if closed_inc else "not found")
