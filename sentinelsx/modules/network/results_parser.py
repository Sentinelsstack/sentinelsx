"""Normalisation of raw scan results into structured data.

:func:`parse` converts the raw dict produced by
:mod:`sentinelsx.modules.network.native_scanner` into a JSON-friendly
:class:`ScanResult` structure with hosts, ports, services and OS info.
:func:`to_json` serialises it for storage/reporting.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Port:
    """A single scanned port with its state and detected service."""

    number: int
    state: str
    service: str = ""
    banner: str = ""


@dataclass
class Host:
    """A scanned host with its open ports and OS guess."""

    address: str
    ports: List[Port] = field(default_factory=list)
    os_guess: Optional[str] = None
    os_confidence: float = 0.0

    def open_ports(self) -> List[Port]:
        """Return only the ports in an open/unfiltered state."""
        return [p for p in self.ports if p.state in ("open", "unfiltered")]


@dataclass
class ScanResult:
    """Normalised outcome of one scan run."""

    target: str
    scan_type: str
    hosts: List[Host] = field(default_factory=list)
    raw: Dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict:
        """Return a JSON-serialisable representation."""
        return {
            "target": self.target,
            "scan_type": self.scan_type,
            "hosts": [
                {
                    "address": h.address,
                    "os_guess": h.os_guess,
                    "os_confidence": h.os_confidence,
                    "ports": [
                        {
                            "port": p.number,
                            "state": p.state,
                            "service": p.service,
                            "banner": p.banner,
                        }
                        for p in h.ports
                    ],
                }
                for h in self.hosts
            ],
        }


def parse(raw: Dict[str, Any]) -> ScanResult:
    """Convert a raw scan dict into a :class:`ScanResult`.

    Args:
        raw: Output of ``native_scanner.scan(...)`` (or its JSON form).

    Returns:
        A populated :class:`ScanResult`.
    """
    if isinstance(raw, str):
        raw = json.loads(raw)

    target = raw.get("target", "")
    os_info = raw.get("os") or {}
    ports = [
        Port(
            number=int(p["port"]),
            state=p.get("state", "unknown"),
            service=p.get("service", "") or "",
            banner=p.get("banner", "") or "",
        )
        for p in raw.get("ports", [])
    ]
    host = Host(
        address=target,
        ports=ports,
        os_guess=os_info.get("guess"),
        os_confidence=float(os_info.get("confidence", 0.0)),
    )
    return ScanResult(
        target=target,
        scan_type=raw.get("scan_type", "unknown"),
        hosts=[host],
        raw=raw,
    )


def to_json(result: ScanResult) -> str:
    """Serialise a :class:`ScanResult` (or a raw dict) to a JSON string."""
    if isinstance(result, ScanResult):
        return json.dumps(result.as_dict(), indent=2)
    return json.dumps(result, indent=2)


def to_dict(result: ScanResult) -> dict:
    """Return the plain dict form of a :class:`ScanResult`."""
    return result.as_dict()


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    from .native_scanner import scan

    res = scan("127.0.0.1", "22,80,443", scan_type="connect", timeout=1.0)
    parsed = parse(res)
    print(to_json(parsed))