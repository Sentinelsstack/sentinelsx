"""WHOIS lookup for SentinelsX recon.

:func:`lookup` wraps ``python-whois`` and normalises the result into a plain
dict that is safe to JSON-serialize and store. The domain is validated first;
all exceptions from the upstream library are caught so a lookup failure never
crashes a larger recon run.
"""

from __future__ import annotations

from typing import Any, Dict

import whois

from ...core.utils import validate_domain

#: Attribute names that python-whois exposes on a :class:`whois.Whois`.
_KNOWN_FIELDS = (
    "domain_name",
    "registrar",
    "whois_server",
    "name_servers",
    "status",
    "emails",
    "creation_date",
    "expiration_date",
    "updated_date",
    "org",
    "country",
    "state",
    "city",
    "address",
    "dnssec",
)


def lookup(domain: str) -> Dict[str, Any]:
    """Return WHOIS registration data for *domain*.

    Args:
        domain: The domain to look up.

    Returns:
        A dict of WHOIS fields (keys present in :data:`_KNOWN_FIELDS` that the
        server returned) plus a ``"domain"`` key and ``"error"`` on failure.
    """
    domain = validate_domain(domain)
    try:
        record = whois.whois(domain)
    except Exception as exc:  # noqa: BLE001 - upstream lib raises many things
        return {"domain": domain, "error": str(exc)}

    data: Dict[str, Any] = {"domain": domain}
    for field in _KNOWN_FIELDS:
        try:
            value = getattr(record, field)
        except Exception:  # noqa: BLE001 - missing attributes on some TLDs
            continue
        data[field] = _normalise(value)
    return data


def _normalise(value: Any) -> Any:
    """Convert a whois value into a JSON-safe form."""
    if value is None:
        return None
    if hasattr(value, "isoformat"):  # datetime/date
        return value.isoformat()
    if isinstance(value, (list, tuple, set)):
        return [_normalise(v) for v in value]
    return str(value)


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    import json

    print(json.dumps(lookup("example.com"), indent=2, default=str))
