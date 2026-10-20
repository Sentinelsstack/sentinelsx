"""Email-security / DNS-hygiene quick checks for SentinelsX recon.

Pure DNS queries (no destinations contacted beyond resolvers):

* **SPF / DMARC**: sender-spoofing protection for the domain's mail: TXT
  records starting with ``v=spf1`` and the ``_dmarc`` TXT record with the
  effective ``p=`` policy.
* **DNSSEC**: presence of DNSKEY records (a validating resolver would report
  the AD flag; presence alone proves the zone is signed).
* **DNSBL reputation**: the domain's A records are checked against curated
  public DNS blocklists (reverse-IP lookups; a hit in ``127.0.0.0/8`` means
  the address is *listed* - commonly a spam/abuse source or compromised host).

The report is fully JSON-serialisable and feeds the findings mappers.
"""

from __future__ import annotations

import ipaddress

import dns.exception
import dns.resolver

from ...core.utils import validate_domain

#: Curated DNS blocklist zones (reverse-IP A-query semantics).
DNSBL_ZONES = (
    "zen.spamhaus.org",
    "b.barracudarecentral.org",
    "dnsbl.sorbs.net",
    "bl.blocklist.de",
)

#: Per-query timeout.
DNS_TIMEOUT = 3.0


def _resolver(timeout: float = DNS_TIMEOUT) -> dns.resolver.Resolver:
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    return resolver


def _txt_query(resolver: dns.resolver.Resolver, name: str) -> list[str]:
    """Return TXT strings for *name* (empty on any answer failure)."""
    try:
        answers = resolver.resolve(name, "TXT")
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.resolver.LifetimeTimeout,
        dns.exception.Timeout,
        OSError,
    ):
        return []
    strings: list[str] = []
    for rdata in answers:
        strings.extend(part.decode("utf-8", "ignore") for part in getattr(rdata, "strings", ()))
    return strings


def _a_records(resolver: dns.resolver.Resolver, name: str, rtype: str = "A") -> list[str]:
    """Return ``rtype`` records as text (empty on any answer failure)."""
    try:
        return [rdata.to_text() for rdata in resolver.resolve(name, rtype)]
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.resolver.LifetimeTimeout,
        dns.exception.Timeout,
        OSError,
    ):
        return []


def check_spf(domain: str, timeout: float = DNS_TIMEOUT) -> dict:
    """SPF record lookup: ``record`` (or ``None``) plus a concise verdict."""
    domain = validate_domain(domain)
    resolver = _resolver(timeout)
    records = [t for t in _txt_query(resolver, domain) if t.lower().startswith("v=spf1")]
    record = records[0] if records else None
    return {
        "record": record,
        "present": record is not None,
        "multiple": len(records) > 1,  # RFC 7208: more than one SPF = permerror
    }


def check_dmarc(domain: str, timeout: float = DNS_TIMEOUT) -> dict:
    """DMARC policy lookup at ``_dmarc.<domain>``."""
    domain = validate_domain(domain)
    resolver = _resolver(timeout)
    record = None
    for text in _txt_query(resolver, f"_dmarc.{domain}"):
        if text.lower().startswith("v=dmarc1"):
            record = text
            break
    policy: str | None = None
    if record:
        for tag in record.split(";"):
            tag = tag.strip().lower()
            if tag.startswith("p="):
                policy = tag[2:].strip()
    return {"record": record, "present": record is not None, "policy": policy}


def check_dnssec(domain: str, timeout: float = DNS_TIMEOUT) -> dict:
    """DNSSEC check: DNSKEY presence at the zone apex."""
    domain = validate_domain(domain)
    resolver = _resolver(timeout)
    keys = _a_records(resolver, domain, "DNSKEY")
    return {"dnskey_count": len(keys), "signed": bool(keys)}


def check_dnsbl(domain: str, timeout: float = DNS_TIMEOUT, zones: tuple = DNSBL_ZONES) -> dict:
    """Check every A record of *domain* against public DNS blocklists.

    Returns ``{"ip": {"zone": listed?}}`` for each resolved address plus an
    ``ips`` convenience list.
    """
    domain = validate_domain(domain)
    resolver = _resolver(timeout)
    ips = _a_records(resolver, domain)

    report: dict[str, dict[str, bool]] = {}
    for ip in ips:
        listed: dict[str, bool] = {}
        reversed_ip = ".".join(reversed(ip.split(".")))
        for zone in zones:
            addresses = _a_records(resolver, f"{reversed_ip}.{zone}")
            # DNSBL semantics: 127.0.0.0/8 answers mean "listed"; other
            # addresses or NXDOMAIN mean "not listed".
            listed[zone] = any(
                ipaddress.ip_address(a) in ipaddress.ip_network("127.0.0.0/8")
                for a in addresses
                if _is_ip(a)
            )
        report[ip] = listed
    return {"ips": ips, "listed": report, "zones": list(zones)}


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def dns_security_report(domain: str, timeout: float = DNS_TIMEOUT) -> dict:
    """Full hygiene report: ``spf``, ``dmarc``, ``dnssec`` and ``dnsbl``."""
    return {
        "domain": validate_domain(domain),
        "spf": check_spf(domain, timeout=timeout),
        "dmarc": check_dmarc(domain, timeout=timeout),
        "dnssec": check_dnssec(domain, timeout=timeout),
        "dnsbl": check_dnsbl(domain, timeout=timeout),
    }


__all__ = [
    "DNSBL_ZONES",
    "check_dmarc",
    "check_dnsbl",
    "check_dnssec",
    "check_spf",
    "dns_security_report",
]
