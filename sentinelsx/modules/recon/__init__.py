"""Reconnaissance module for SentinelsX (Strix-like).

Provides passive and active subdomain enumeration, DNS record resolution,
WHOIS lookups and technology fingerprinting. All network requests are
timeout-bounded and every domain input is validated to prevent SSRF and
command injection.

The :class:`Recon` facade in this package combines the sub-modules into a
single structured result.
"""

from ._facade import Recon
from .dns import resolve_records
from .subdomains import (
    active_enumeration,
    passive_enumeration,
    zone_transfer,
)
from .tech_detect import detect
from .whois import lookup

__all__ = [
    "Recon",
    "active_enumeration",
    "detect",
    "lookup",
    "passive_enumeration",
    "resolve_records",
    "zone_transfer",
]
