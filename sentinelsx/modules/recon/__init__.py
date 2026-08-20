"""Reconnaissance module for SentinelsX (Strix-like).

Provides passive and active subdomain enumeration, DNS record resolution,
WHOIS lookups and technology fingerprinting. All network requests are
timeout-bounded and every domain input is validated to prevent SSRF and
command injection.

The :class:`Recon` facade in this package combines the sub-modules into a
single structured result.
"""

from .subdomains import (
    active_enumeration,
    passive_enumeration,
    zone_transfer,
)
from .dns import resolve_records
from .whois import lookup
from .tech_detect import detect
from ._facade import Recon

__all__ = [
    "Recon",
    "passive_enumeration",
    "active_enumeration",
    "zone_transfer",
    "resolve_records",
    "lookup",
    "detect",
]
