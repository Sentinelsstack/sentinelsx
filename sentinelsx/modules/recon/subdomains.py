"""Subdomain enumeration for SentinelsX recon.

Three techniques are provided:

* :func:`passive_enumeration` - certificate transparency (crt.sh) plus
  optional API-based sources (VirusTotal, SecurityTrails).
* :func:`active_enumeration` - DNS brute forcing against a wordlist.
* :func:`zone_transfer` - attempt an AXFR against each authoritative name
  server.

All requests carry a timeout and a User-Agent; the domain is validated with
:func:`sentinelsx.core.utils.validate_domain` before any network traffic.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed

import dns.resolver
import dns.zone
import requests

from ...core.http_proxy import proxies
from ...core.utils import validate_domain

#: Default timeout (seconds) for every HTTP request made by this module.
HTTP_TIMEOUT = 10
#: Default timeout (seconds) for every DNS query made by this module.
DNS_TIMEOUT = 3
#: How many results to request from the passive sources (limit).
MAX_RESULTS = 2000
#: How many concurrent DNS queries the active enumerator fires at once.
ACTIVE_MAX_WORKERS = 50
#: A descriptive, polite User-Agent for passive lookups.
USER_AGENT = "SentinelsX/0.1.0 (reconnaissance; contact: local operator)"


def passive_enumeration(
    domain: str,
    virustotal_key: str | None = None,
    securitytrails_key: str | None = None,
    timeout: int = HTTP_TIMEOUT,
    max_results: int = MAX_RESULTS,
) -> set[str]:
    """Collect subdomains from passive sources without touching the target.

    Always queries crt.sh (no API key required). If *virustotal_key* or
    *securitytrails_key* are supplied, those APIs are queried as well. Failures
    are recorded and skipped so a single dead source never aborts the run.

    Args:
        domain: The root domain to enumerate (e.g. ``example.com``).
        virustotal_key: Optional VirusTotal v2 API key.
        securitytrails_key: Optional SecurityTrails API key.
        timeout: Per-request HTTP timeout in seconds.
        max_results: Upper bound on the number of returned subdomains.

    Returns:
        A set of lower-cased subdomain names (including ``domain`` itself
        when present in the sources).
    """
    domain = validate_domain(domain)
    found: set[str] = set()

    found |= _from_crtsh(domain, timeout=timeout, max_results=max_results)
    if not found:  # crt.sh is frequently down; fall back to key-free sources.
        found |= _from_hackertarget(domain, timeout=timeout)
    if virustotal_key:
        found |= _from_virustotal(domain, virustotal_key, timeout=timeout)
    if securitytrails_key:
        found |= _from_securitytrails(domain, securitytrails_key, timeout=timeout)

    # Drop entries that do not belong to the target domain.
    suffix = "." + domain
    return {
        sub.lower()
        for sub in found
        if sub.lower() == domain or sub.lower().endswith(suffix)
    }


def active_enumeration(
    domain: str,
    wordlist_path: str | None = None,
    timeout: int = DNS_TIMEOUT,
) -> set[str]:
    """Brute-force subdomains by resolving ``<word>.<domain>`` records.

    Uses the default wordlist ``data/wordlists/subdomains.txt`` unless
    *wordlist_path* is given. A subdomain counts as found when it resolves to
    at least one A or AAAA record.

    Args:
        domain: The root domain to enumerate.
        wordlist_path: Path to a newline-separated wordlist file.
        timeout: Per-query DNS timeout in seconds.

    Returns:
        Set of resolving subdomains (lower-cased, without trailing dot).
    """
    domain = validate_domain(domain)
    words = _load_wordlist(wordlist_path)
    found: set[str] = set()

    def _resolves(word: str) -> str | None:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = timeout
        resolver.timeout = timeout
        name = f"{word}.{domain}"
        try:
            answers = resolver.resolve(name, "A")
            if any(rdata for rdata in answers):
                return name.lower()
        except (
            dns.resolver.NXDOMAIN,
            dns.resolver.NoAnswer,
            dns.resolver.NoNameservers,
            dns.resolver.LifetimeTimeout,
            dns.exception.Timeout,
        ):
            pass
        return None

    with ThreadPoolExecutor(max_workers=ACTIVE_MAX_WORKERS) as pool:
        futures = [pool.submit(_resolves, word) for word in words]
        for future in as_completed(futures):
            hit = future.result()
            if hit:
                found.add(hit)
    return found


def zone_transfer(domain: str, timeout: int = DNS_TIMEOUT) -> list[dict]:
    """Attempt a DNS zone transfer (AXFR) against the domain's name servers.

    Args:
        domain: The domain whose zone should be transferred.
        timeout: Per-query DNS timeout in seconds.

    Returns:
        A list of records: ``{"server": ..., "records": [zone rows...]}``.
        Empty when no name server allows the transfer.
    """
    domain = validate_domain(domain)
    ns_records = _resolve_nameservers(domain, timeout=timeout)
    results: list[dict] = []

    for ns in ns_records:
        try:
            zone = dns.zone.from_xfr(dns.query.xfr(ns, domain, lifetime=timeout))
            rows = [str(rdata) for (_, rdata) in zone.iterate_rdatasets()]
            results.append({"server": ns, "records": rows})
        except (
            dns.query.BadResponse,
            dns.query.TransferError,
            dns.exception.FormError,
            dns.exception.Timeout,
            OSError,
        ):
            continue
    return results


def _load_wordlist(wordlist_path: str | None) -> list[str]:
    """Load the subdomain wordlist, returning a sane default if absent."""
    from pathlib import Path

    words: list[str] = []
    if wordlist_path:
        path = Path(wordlist_path)
    else:
        from ...core.utils import resource_path

        path = resource_path("data", "wordlists", "subdomains.txt")
    if path.exists():
        words = [
            line.strip().lower()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ]
    words = [w for w in words if not any(c in w for c in " \t.*/\\") and len(w) <= 63]
    return words


def _from_crtsh(domain: str, timeout: int, max_results: int) -> set[str]:
    """Query crt.sh certificate transparency log for subdomains.

    Retries once after a short backoff because crt.sh frequently returns
    502/timeouts under load. Failures are swallowed so a dead source never
    aborts the enumeration.
    """
    url = "https://crt.sh/"
    params = {"q": f"%25.{domain}", "output": "json"}
    headers = {"User-Agent": USER_AGENT}
    found: set[str] = set()
    for attempt in (1, 2):
        try:
            resp = requests.get(
                url, params=params, headers=headers, timeout=timeout, proxies=proxies()
            )
            resp.raise_for_status()
            for entry in resp.json():
                name = entry.get("name_value", "")
                for raw in name.splitlines():
                    raw = raw.strip().lower()
                    if raw and raw != domain and "*" not in raw or raw == domain:
                        found.add(raw)
                if len(found) >= max_results:
                    return found
            return found
        except (requests.RequestException, ValueError):
            if attempt == 1:
                import time

                time.sleep(1.0)
    return found


def _from_hackertarget(domain: str, timeout: int) -> set[str]:
    """Query the key-free HackerTarget hostsearch API for subdomains."""
    url = "https://api.hackertarget.com/hostsearch/"
    headers = {"User-Agent": USER_AGENT}
    found: set[str] = set()
    try:
        resp = requests.get(
            url, params={"q": domain}, headers=headers, timeout=timeout, proxies=proxies()
        )
        resp.raise_for_status()
        for line in resp.text.splitlines():
            sub = line.split(",")[0].strip().lower()
            if sub and "*" not in sub:
                found.add(sub)
    except (requests.RequestException, ValueError):
        pass
    return found


def _from_virustotal(domain: str, api_key: str, timeout: int) -> set[str]:
    """Query the VirusTotal v2 subdomains endpoint (requires an API key)."""
    url = "https://www.virustotal.com/vtapi/v2/domain/report"
    headers = {"User-Agent": USER_AGENT}
    found: set[str] = set()
    try:
        resp = requests.get(
            url,
            params={"apikey": api_key, "domain": domain},
            headers=headers,
            timeout=timeout,
            proxies=proxies(),
        )
        resp.raise_for_status()
        data = resp.json()
        for sub in data.get("subdomains", []) or []:
            found.add(str(sub).strip().lower())
    except (requests.RequestException, ValueError):
        pass
    return found


def _from_securitytrails(domain: str, api_key: str, timeout: int) -> set[str]:
    """Query the SecurityTrails list-subdomains endpoint (requires a key)."""
    url = f"https://api.securitytrails.com/v1/domain/{domain}/subdomains"
    headers = {
        "User-Agent": USER_AGENT,
        "APIKEY": api_key,
        "Accept": "application/json",
    }
    found: set[str] = set()
    try:
        resp = requests.get(url, headers=headers, timeout=timeout, proxies=proxies())
        resp.raise_for_status()
        data = resp.json()
        for sub in data.get("subdomains", []) or []:
            found.add(f"{sub}.{domain}".lower())
    except (requests.RequestException, ValueError):
        pass
    return found


def _resolve_nameservers(domain: str, timeout: int) -> list[str]:
    """Resolve the NS records for *domain* to a list of server addresses."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = timeout
    resolver.timeout = timeout
    servers: list[str] = []
    try:
        answers = resolver.resolve(domain, "NS")
        for rdata in answers:
            servers.append(str(rdata.target).rstrip("."))
    except (
        dns.resolver.NXDOMAIN,
        dns.resolver.NoAnswer,
        dns.resolver.NoNameservers,
        dns.resolver.LifetimeTimeout,
        dns.exception.Timeout,
    ):
        pass
    return servers


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    d = "example.com"
    print("passive (crt.sh):", sorted(passive_enumeration(d))[:10])
    print("NS:", _resolve_nameservers(d, timeout=3))
    print("zone transfer:", zone_transfer(d))
