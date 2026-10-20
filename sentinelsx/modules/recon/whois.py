"""WHOIS lookup for SentinelsX recon.

:func:`lookup` wraps ``python-whois`` and normalises the result into a plain
dict that is safe to JSON-serialize and store. The domain is validated first;
all exceptions from the upstream library are caught so a lookup failure never
crashes a larger recon run.

If the classic port-43 WHOIS servers are unreachable (some registries are
offline or firewalled from the testing network), the lookup falls back to
**RDAP over HTTPS** (IANA RDAP bootstrap via ``rdap.org``, port 443), which
returns the same registration facts through a modern protocol. RDAP is tried
against the full domain first, then progressively shorter registrable-domain
suffixes (``ed.ac.uk``-style second-level registries only serve the
registrable domain).
"""

from __future__ import annotations

import logging
from typing import Any, Iterator

import requests
import whois

from ...core.http_proxy import proxies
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

#: Fields whose presence means port-43 WHOIS actually returned data.
_USEFUL_FIELDS = (
    "domain_name",
    "registrar",
    "name_servers",
    "creation_date",
    "expiration_date",
    "emails",
    "status",
    "org",
    "country",
)

#: Seconds for the socket-level query performed by python-whois.
WHOIS_TIMEOUT = 10

#: Seconds for the RDAP HTTPS request.
RDAP_TIMEOUT = 25

#: RDAP bootstrap gateway (IANA); it redirects to the authoritative RDAP server.
RDAP_ENDPOINT = "https://rdap.org/domain/{}"

#: User-Agent for RDAP requests (mirrors tech_detect).
USER_AGENT = "SentinelsX/0.1.0 (whois rdap fallback; local operator)"

_LOGGER = logging.getLogger(__name__)


def lookup(domain: str) -> dict[str, Any]:
    """Return WHOIS registration data for *domain*.

    Tries classic WHOIS (port 43) first; when the registry does not answer,
    falls back to RDAP over HTTPS. RDAP is attempted on the domain itself and
    then on progressively shorter registrable-domain suffixes.

    Args:
        domain: The domain to look up.

    Returns:
        A dict of WHOIS fields (keys present in :data:`_KNOWN_FIELDS` that the
        server returned) plus a ``"domain"`` key, a ``"source"`` key
        (``"port43"`` or ``"rdap"``) and an ``"error"`` key on failure.
    """
    domain = validate_domain(domain)

    record = _port43_lookup(domain)
    if record is not None and _useful(record):
        result = _from_port43(record, domain)
        result["source"] = "port43"
        return result

    rdap = _rdap_lookup(domain)
    if rdap.get("record") is not None:
        result = rdap["record"]
        result["source"] = "rdap"
        if result.get("domain") and result["domain"] != domain:
            # the registry served a shorter registrable-domain suffix
            result["queried_domain"] = domain
        return result

    error = _combine_errors(record, rdap.get("error"))
    return {"domain": domain, "error": error, "source": None}


def _port43_lookup(domain: str) -> dict[str, Any] | None:
    """Run python-whois; return ``None``-safe record dict or ``None`` on crash."""
    try:
        return dict(whois.whois(domain, timeout=WHOIS_TIMEOUT, quiet=True))
    except Exception as exc:  # noqa: BLE001 - upstream lib raises many things
        _LOGGER.debug("port-43 WHOIS failed for %s: %s", domain, exc)
        return {"__error__": str(exc)}


def _from_port43(record: dict[str, Any], domain: str) -> dict[str, Any]:
    """Normalise a python-whois record into a plain dict."""
    data: dict[str, Any] = {"domain": domain}
    for field in _KNOWN_FIELDS:
        try:
            value = record.get(field)
        except Exception as exc:  # noqa: BLE001 - missing attributes on some TLDs
            _LOGGER.debug("WHOIS field %s missing: %s", field, exc)
            continue
        if value is not None:
            data[field] = _normalise(value)
    return data


def _useful(record: dict[str, Any] | None) -> bool:
    """True when the port-43 record carries at least one real value."""
    if not record or "__error__" in record:
        return False
    return any(record.get(field) for field in _USEFUL_FIELDS)


def _rdap_candidates(domain: str) -> Iterator[str]:
    """Yield the domain, then shorter registrable suffixes (max 3 queries)."""
    labels = domain.rstrip(".").split(".")
    if len(labels) < 2:
        return
    attempts = 0
    for n in range(len(labels), 1, -1):
        yield ".".join(labels[-n:])
        attempts += 1
        if attempts >= 3:
            return


def _rdap_lookup(domain: str) -> dict[str, Any]:
    """Query the RDAP gateway over HTTPS; returns ``record``/``error`` key."""
    last_error = "RDAP unavailable"
    for candidate in _rdap_candidates(domain):
        url = RDAP_ENDPOINT.format(candidate)
        try:
            resp = requests.get(
                url,
                headers={"Accept": "application/rdap+json", "User-Agent": USER_AGENT},
                timeout=RDAP_TIMEOUT,
                verify=True,
                proxies=proxies(),
            )
        except requests.RequestException as exc:
            last_error = f"RDAP ({url}): {exc}"
            _LOGGER.debug("%s", last_error)
            continue
        if resp.status_code == 404:
            last_error = f"RDAP ({url}): 404 not registered"
            _LOGGER.debug("%s", last_error)
            continue
        try:
            resp.raise_for_status()
            payload = resp.json()
        except (requests.RequestException, ValueError) as exc:
            last_error = f"RDAP ({url}): malformed response ({exc})"
            _LOGGER.debug("%s", last_error)
            continue
        return {"record": _rdap_to_record(payload, candidate, url)}

    return {"record": None, "error": last_error}


def _rdap_events(payload: dict[str, Any]) -> dict[str, Any]:
    """Map RDAP ``events`` onto the python-whois date field names."""
    mapping = {
        "registration": "creation_date",
        "expiration": "expiration_date",
        "last changed": "updated_date",
        "transfer": "updated_date",
    }
    out: dict[str, Any] = {}
    for event in payload.get("events", []):
        action, date = event.get("eventAction"), event.get("eventDate")
        field = mapping.get(str(action).lower())
        if field and field not in out and date:
            out[field] = date
    return out


def _vcard_value(entity: dict[str, Any], prop: str) -> Any:
    """Extract the first ``prop`` (fn/email/...) value from a vCard entity."""
    vcard = entity.get("vcardArray")
    if not isinstance(vcard, list) or len(vcard) < 2:
        return None
    for item in vcard[1]:
        if isinstance(item, list) and str(item[0]).lower() == prop:
            for part in item[3:]:
                if isinstance(part, str) and part.strip():
                    return part
    return None


def _registrar_entity(payload: dict[str, Any]) -> dict[str, Any] | None:
    """The RDAP entity acting as registrar (fallback: the first named one)."""
    named = None
    for entity in payload.get("entities", []):
        roles = {str(r).lower() for r in entity.get("roles", [])}
        if "registrar" in roles:
            return entity
        if named is None and _vcard_value(entity, "fn"):
            named = entity
    return named


def _rdap_emails(payload: dict[str, Any]) -> list[str]:
    """Collect email addresses from all entity vCards."""
    emails: list[str] = []
    for entity in payload.get("entities", []):
        value = _vcard_value(entity, "email")
        if value and value not in emails:
            emails.append(value)
    return emails


def _rdap_to_record(payload: dict[str, Any], domain: str, url: str) -> dict[str, Any]:
    """Convert an RDAP JSON payload into the python-whois-shaped dict."""
    record: dict[str, Any] = {"domain": domain, "domain_name": domain,
                              "whois_server": url}

    record.update(_rdap_events(payload))

    registrar = _registrar_entity(payload)
    if registrar:
        name = _vcard_value(registrar, "fn")
        if name:
            record["registrar"] = name

    emails = _rdap_emails(payload)
    if emails:
        record["emails"] = emails

    servers = [
        ns.get("ldhName") for ns in payload.get("nameservers", []) if ns.get("ldhName")
    ]
    if servers:
        record["name_servers"] = servers

    status = payload.get("status")
    if status:
        record["status"] = status

    secure = payload.get("secureDNS") or {}
    if "zoneSigned" in secure:
        record["dnssec"] = "signed" if secure.get("zoneSigned") else "unsigned"

    return {field: _normalise(value) for field, value in record.items()}


def _combine_errors(record: dict[str, Any] | None, rdap_error: str | None) -> str:
    """Merge port-43 and RDAP failures into one actionable message."""
    whois_error = (record or {}).get("__error__") or "no data returned (port 43)"
    detail = f"WHOIS port 43: {whois_error}"
    hint = (
        "hint: the registry's WHOIS server is down or blocks port 43 from "
        "this network"
    )
    if rdap_error:
        return f"{detail}; {rdap_error}; {hint}"
    return f"{detail}; {hint}"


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
