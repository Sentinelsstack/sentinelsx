"""DNS record resolution for SentinelsX recon.

:func:`resolve_records` returns every common record type for a validated
domain as a structured dictionary, so the CLI/reporting layer never has to
re-query the resolver.
"""

from __future__ import annotations

from typing import Dict, List

import dns.resolver

from ...core.utils import validate_domain

#: Record types collected by :func:`resolve_records`, in order.
RECORD_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CNAME")
#: Default per-query timeout in seconds.
DNS_TIMEOUT = 3


def resolve_records(
    domain: str,
    timeout: int = DNS_TIMEOUT,
    record_types: tuple = RECORD_TYPES,
) -> Dict[str, list]:
    """Resolve the DNS records of *domain*.

    Args:
        domain: The domain to query (validated with
            :func:`sentinelsx.core.utils.validate_domain`).
        timeout: Per-query DNS timeout in seconds.
        record_types: Which record types to collect.

    Returns:
        A dict mapping record type -> list of string values, e.g.::

            {
                "A": ["93.184.216.34"],
                "MX": ["10 mx.example.com."],
                ...
            }

        Types that do not resolve are omitted from the result.
    """
    domain = validate_domain(domain)
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout

    result: Dict[str, list] = {}
    for rtype in record_types:
        try:
            answers = resolver.resolve(domain, rtype)
            values = [rdata.to_text() for rdata in answers]
            if values:
                result[rtype] = values
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.resolver.LifetimeTimeout,
            dns.exception.Timeout,
        ):
            continue
    return result


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    import json

    print(json.dumps(resolve_records("example.com"), indent=2))
