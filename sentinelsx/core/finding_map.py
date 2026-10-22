"""Mapping layer: module result dialects -> canonical :class:`Finding` list.

One adapter per producing module family. Adapters are pure functions (no
database, no I/O) so they are trivially testable, and they are deliberately
conservative: a chatty or malformed result must never fail the caller.

Conventions:

* ``evidence`` carries self-contained proof (banners, probe output).
* Remediation text is included whenever the module knows a fix.
* Secrets (cracked passwords, usernames' passwords) are **never** stored —
  neither in ``evidence`` nor ``raw``.
"""

from __future__ import annotations

from typing import Any, Callable

from .cvss import score_finding
from .findings import (
    SEVERITIES,
    SEVERITY_RANK,
    Finding,
    last_persistence_error,
    normalise_severity,
    save_findings,
)

_SEVERITY_NAMES = {rank: name for rank, name in enumerate(SEVERITIES)}

#: Port states counted as "reachable enough" to generate a finding.
_OPEN_STATES = ("open", "unfiltered", "open|filtered")

#: Max stored probe/script output length (the DB already caps scan banners).
_EVIDENCE_MAX = 512

#: Human titles for web module finding types (`vuln_scan._finding`).
_WEB_TITLES: dict[str, str] = {
    "reflected_xss": "Reflected XSS",
    "reflected_xss_form": "Reflected XSS (form)",
    "sqli_error_based": "Error-based SQL injection",
    "sqli_boolean_based": "Boolean-based SQL injection",
    "sqli_time_based": "Time-based blind SQL injection",
    "nosql_operator_injection": "NoSQL injection (operator injection)",
    "nosql_auth_bypass": "NoSQL injection (authentication bypass)",
    "nosql_time_based": "NoSQL injection (time-based blind)",
    "lfi": "Local file inclusion (LFI)",
    "open_redirect": "Open redirect",
    "insecure_cookie": "Insecure cookie flags",
    "missing_security_header": "Missing security header",
    "request_error": "Request error",
}

#: Severity floor for deterministic defect classes: even an "unconfirmed"
#: error-based SQLi stays critical, a form XSS stays high, etc.
_WEB_SEVERITY_FLOOR: dict[str, str] = {
    "sqli_error_based": "critical",
    "sqli_time_based": "critical",
    "nosql_auth_bypass": "critical",
    "nosql_time_based": "critical",
    "nosql_operator_injection": "high",
    "lfi": "critical",
    "reflected_xss_form": "high",
    "sqli_boolean_based": "high",
}

#: Default remediation per web finding type.
_WEB_REMEDIATION: dict[str, str] = {
    "reflected_xss": "HTML-encode untrusted output and apply a strict CSP.",
    "reflected_xss_form": "HTML-encode untrusted output and apply a strict CSP.",
    "sqli_error_based": "Use parameterised queries / prepared statements.",
    "sqli_boolean_based": (
        "Use parameterised queries; eliminate boolean-differential responses."
    ),
    "sqli_time_based": (
        "Use parameterised queries / prepared statements; rate-limit and "
        "remove unbounded query construction."
    ),
    "nosql_operator_injection": (
        "Validate and type-check request data before it reaches the query "
        "engine; reject operator objects in user input."
    ),
    "nosql_auth_bypass": (
        "Never pass raw request objects into a database query; validate "
        "types and use an allowlist of expected fields."
    ),
    "nosql_time_based": (
        "Remove $where / JS evaluation from user-reachable queries and "
        "apply strict field validation."
    ),
    "lfi": "Whitelist included paths; reject traversal characters.",
    "open_redirect": "Validate redirect targets against an allowlist.",
    "insecure_cookie": "Set Secure, HttpOnly and SameSite cookie flags.",
    "missing_security_header": "Return the documented response header.",
}


def _truncate(value: Any, limit: int = _EVIDENCE_MAX) -> str:
    return "" if value is None else str(value)[:limit]


# -- adapters ------------------------------------------------------------------


def from_scan(raw: dict[str, Any]) -> list[Finding]:
    """Map a network scan result into findings.

    Accepts the raw native dict (``{"target", "ports": [...], "os": {...}}``)
    or the nmap backend dict (``{"hosts": [...], "scripts": [...], ...}``).
    """
    findings: list[Finding] = []
    target = str(raw.get("target", ""))

    def _port_finding(host: str, entry: dict[str, Any]) -> None:
        state = entry.get("state", "")
        if state not in _OPEN_STATES:
            return
        port = entry.get("port")
        if not isinstance(port, int):
            return
        service = entry.get("service") or ""
        banner = _truncate(entry.get("banner"))
        findings.append(
            Finding(
                module="scan",
                category="port",
                title=f"Open port {port} ({service or 'unknown service'})",
                severity="info",
                target=host,
                port=port,
                evidence=banner or f"state={state}",
                raw={
                    "state": state,
                    "service": service,
                    **({"banner": entry.get("banner")} if banner else {}),
                },
            )
        )

    hosts = raw.get("hosts")
    if isinstance(hosts, list) and hosts:
        for host in hosts:
            host_addr = str(host.get("address") or target)
            for entry in host.get("ports") or []:
                if isinstance(entry, dict):
                    _port_finding(host_addr, entry)
            os_entry = host.get("os")
            if isinstance(os_entry, dict) and os_entry.get("guess"):
                findings.append(
                    Finding(
                        module="scan",
                        category="host",
                        title=f"OS fingerprint: {os_entry['guess']}",
                        target=host_addr,
                        evidence=_truncate(
                            os_entry.get(
                                "confidence",
                                f"ttl={os_entry.get('ttl')}" + (
                                    f" window={os_entry.get('window')}"
                                    if os_entry.get("window")
                                    else ""
                                ),
                            )
                        ),
                        raw=os_entry,
                    )
                )
    else:
        for entry in raw.get("ports") or []:
            if isinstance(entry, dict):
                _port_finding(target, entry)
        os_entry = raw.get("os")
        if isinstance(os_entry, dict) and os_entry.get("guess"):
            findings.append(
                Finding(
                    module="scan",
                    category="host",
                    title=f"OS fingerprint: {os_entry['guess']}",
                    target=target,
                    evidence=_truncate(
                        f"ttl={os_entry.get('ttl')} window={os_entry.get('window')} "
                        f"confidence={os_entry.get('confidence')}"
                    ),
                    raw=os_entry,
                )
            )

    for script in raw.get("scripts") or []:
        pid = str(script.get("id", ""))
        port = script.get("port")
        if not pid:
            continue
        findings.append(
            Finding(
                module="scan",
                category="service-script",
                title=f"Service probe '{pid}' on port {port}",
                target=target,
                port=port if isinstance(port, int) else None,
                evidence=_truncate(script.get("output")),
                raw={"id": pid, "port": port},
            )
        )
    return findings


def from_webapp(result: dict[str, Any]) -> list[Finding]:
    """Map a webapp test result (``WebApp().run`` output) into findings."""
    findings: list[Finding] = []
    for item in result.get("findings") or []:
        ftype = str(item.get("type", "unknown"))
        url = str(item.get("url", item.get("target", "")))
        severity = normalise_severity(item.get("severity", "medium"))
        if ftype in _WEB_SEVERITY_FLOOR:
            severity = _SEVERITY_NAMES[
                max(
                    _rank_of(severity),
                    _rank_of(_WEB_SEVERITY_FLOOR[ftype]),
                )
            ]
        param = item.get("param") or ""
        evidence = _truncate(item.get("evidence", ""))
        if param:
            evidence = f"param={param} {evidence}".strip()
        # A real CVSS vector per finding class (never a score made up from
        # the severity) and the detector's own confidence.
        score, vector, source = score_finding(ftype)
        findings.append(
            Finding(
                module="webapp",
                category="web-vuln",
                title=_WEB_TITLES.get(ftype, ftype.replace("_", " ").title()),
                severity=severity,
                target=url,
                cvss=score,
                cvss_vector=vector,
                cvss_source=source,
                confidence=str(item.get("confidence", "")),
                evidence=evidence,
                remediation=_WEB_REMEDIATION.get(ftype, ""),
                raw=item,
            )
        )
    return findings


def from_defensive(result: dict[str, Any]) -> list[Finding]:
    """Map a defensive assessment result into findings (near 1:1 dialect)."""
    findings: list[Finding] = []
    for item in result.get("findings") or []:
        findings.append(
            Finding(
                module="defensive",
                category="vulnerability",
                title=str(item.get("name", "vulnerability")),
                severity=item.get("severity", "medium"),
                target=str(item.get("host", "")),
                port=item.get("port") if isinstance(item.get("port"), int) else None,
                cvss=item.get("cvss") if isinstance(item.get("cvss"), float) else None,
                evidence=str(item.get("description", "")),
                remediation=str(item.get("remediation", "")),
                raw=item,
            )
        )
    return findings


def from_recon(result: dict[str, Any]) -> list[Finding]:
    """Map recon results - only *issues*, not inventory (subdomains & DNS
    records are assets, not findings), stay out of the findings table."""
    findings: list[Finding] = []
    target = str(result.get("target", ""))

    transfers = result.get("zone_transfer") or []
    if transfers:
        servers = [t.get("server", "?") for t in transfers if isinstance(t, dict)]
        findings.append(
            Finding(
                module="recon",
                category="zone-transfer",
                title="DNS zone transfer permitted",
                severity="low",
                target=target,
                evidence=f"servers: {', '.join(str(s) for s in servers)}",
                remediation="Restrict AXFR/IXFR on every authoritative NS.",
                raw={"servers": [str(s) for s in servers]},
            )
        )

    tech = result.get("technologies")
    if isinstance(tech, dict):
        for item in tech.get("technologies") or []:
            name = str(item.get("name", ""))
            if not name:
                continue
            findings.append(
                Finding(
                    module="recon",
                    category="technology",
                    title=f"Detected technology: {name}",
                    severity="info",
                    target=str(tech.get("url") or target),
                    evidence=(
                        f"category={item.get('category') or '-'} "
                        f"confidence={item.get('confidence', 0)}"
                    ),
                    raw=item,
                )
            )

    dsec = result.get("dns_security")
    if isinstance(dsec, dict):
        dom = str(dsec.get("domain") or target)
        spf = dsec.get("spf") or {}
        if not spf.get("present"):
            findings.append(
                Finding(
                    module="recon",
                    category="spf",
                    title="No SPF record (email sender spoofing possible)",
                    severity="low",
                    target=dom,
                    evidence="no v=spf1 TXT record at the zone apex",
                    remediation=(
                        "Publish an SPF TXT record listing authorized senders."
                    ),
                    raw={"domain": dom},
                )
            )
        elif spf.get("multiple"):
            findings.append(
                Finding(
                    module="recon",
                    category="spf",
                    title="Multiple SPF records (RFC 7208 permerror)",
                    severity="medium",
                    target=dom,
                    evidence="more than one v=spf1 TXT record",
                    remediation="Merge SPF records into a single policy.",
                    raw={"domain": dom},
                )
            )
        dmarc = dsec.get("dmarc") or {}
        if not dmarc.get("present"):
            findings.append(
                Finding(
                    module="recon",
                    category="dmarc",
                    title="No DMARC record (no spoofing feedback policy)",
                    severity="low",
                    target=dom,
                    evidence="no _dmarc TXT record",
                    remediation="Publish a DMARC record (start with p=quarantine).",
                    raw={"domain": dom},
                )
            )
        elif dmarc.get("policy") in (None, "", "none"):
            findings.append(
                Finding(
                    module="recon",
                    category="dmarc",
                    title="DMARC policy 'none' (monitoring only)",
                    severity="info",
                    target=dom,
                    evidence=str(dmarc.get("record", "")),
                    remediation="Consider raising the policy to quarantine/reject.",
                    raw={"domain": dom, "policy": dmarc.get("policy")},
                )
            )
        dnsbl = dsec.get("dnsbl") or {}
        for ip, listings in (dnsbl.get("listed") or {}).items():
            bad = [z for z, hit in listings.items() if hit]
            if not bad:
                continue
            findings.append(
                Finding(
                    module="recon",
                    category="dnsbl",
                    title=f"IP {ip} listed on DNS blocklists",
                    severity="medium" if len(bad) == 1 else "high",
                    target=dom,
                    evidence=f"zones: {', '.join(bad)}",
                    remediation="Investigate the cause; delist or clean up the source.",
                    raw={"ip": ip, "zones": bad},
                )
            )

    return findings


def from_password_brute(result: dict[str, Any]) -> list[Finding]:
    """Map an online brute-force result. Passwords are never persisted."""
    findings: list[Finding] = []
    service = str(result.get("service", "unknown"))
    host = str(result.get("host", ""))
    port = result.get("port") if isinstance(result.get("port"), int) else None
    attempts = result.get("attempts", "")
    for credential in result.get("credentials") or []:
        username = str(credential.get("username", ""))
        findings.append(
            Finding(
                module="password",
                category="credential",
                title=f"Valid credentials found for {service}",
                severity="high",
                target=host,
                port=port,
                evidence=f"username '{username}' ({attempts} attempts)",
                remediation="Rotate the credential and enforce MFA/rate limits.",
                raw=None,
            )
        )
    return findings


def from_password_crack(result: dict[str, Any]) -> list[Finding]:
    """Map an offline hash-cracking result. Only hash prefixes are stored."""
    algorithm = str(result.get("algorithm", "hash"))
    findings: list[Finding] = []
    for cracked in result.get("cracked") or result.get("cracked_hashes") or []:
        digest = str(cracked.get("hash", ""))
        findings.append(
            Finding(
                module="password",
                category="hash-cracked",
                title=f"{algorithm} hash cracked via wordlist",
                severity="medium",
                evidence=f"hash prefix: {digest[:16]}…",
                remediation="Migrate to bcrypt/argon2 with per-user salts.",
                raw=None,
            )
        )
    return findings


def _rank_of(severity: Any) -> int:
    return SEVERITY_RANK.get(normalise_severity(severity), 0)


def _password_dispatch(result: dict[str, Any]) -> list[Finding]:
    """Password module results: brute shapes carry ``credentials``, crack
    shapes carry ``cracked``."""
    if "credentials" in result:
        return from_password_brute(result)
    return from_password_crack(result)


#: Dispatch table used by :func:`results_to_findings`.
ADAPTERS: dict[str, Callable[[dict[str, Any]], list[Finding]]] = {
    "scan": from_scan,
    "webapp": from_webapp,
    "defensive": from_defensive,
    "recon": from_recon,
    "password": _password_dispatch,
}

#: Error of the most recent failed adapter call (see :func:`last_mapping_error`).
_LAST_ERROR: str | None = None


def results_to_findings(module: str, result: dict[str, Any]) -> list[Finding]:
    """Entry point: map *result* (any accepted module shape) into findings.

    Unknown modules return an empty list (adapters are opt-in per family).

    A *failing* adapter is reported through :func:`last_mapping_error` so a
    caller that gates a pipeline (see ``sentinelsx ci``) can tell "the target
    is clean" apart from "the mapping broke" - a silent failure would make a
    security gate pass.
    """
    global _LAST_ERROR
    _LAST_ERROR = None
    adapter = ADAPTERS.get(module)
    if adapter is None:
        return []
    try:
        return adapter(result)
    except Exception as exc:  # noqa: BLE001 - mapping must never fail the caller
        _LAST_ERROR = f"{type(exc).__name__}: {exc}"
        return []


def last_mapping_error() -> str | None:
    """Return the error of the last failed :func:`results_to_findings` call."""
    return _LAST_ERROR


def persist_results(
    module: str,
    result: dict[str, Any],
    persist: bool = True,
    *,
    target: str | None = None,
    options: dict[str, Any] | None = None,
) -> int:
    """Map + persist findings for *result*. Returns the stored count.

    Every call records one run row (schema v7), including clean runs with no
    findings, and binds the written findings through ``run_id``.  ``target``
    overrides the target advertised by *result*; *options* is stored as run
    metadata (never secret material).

    ``0`` means "nothing to store", ``-1`` means "the write failed" (see
    :func:`sentinelsx.core.findings.last_persistence_error`).
    """
    if not persist:
        return 0
    from .runs import finish_run, record_run

    findings = results_to_findings(module, result)
    mapping_error = last_mapping_error()
    resolved_target = str(
        target or result.get("target") or result.get("host") or ""
    )
    try:
        run_id = record_run(
            module=module,
            target=resolved_target,
            status="running",
            options=options,
        )
    except Exception:  # noqa: BLE001 - keep the best-effort persistence contract
        # The ledger is optional metadata: if it cannot be written, still try
        # to store the findings without a run id (the old behaviour).
        return save_findings(findings)

    saved = save_findings(findings, run_id=run_id)
    try:
        if saved < 0:
            finish_run(
                run_id,
                status="failed",
                error=last_persistence_error() or "finding write failed",
            )
        elif mapping_error:
            finish_run(run_id, status="failed", error=mapping_error)
        else:
            finish_run(run_id, status="finished")
    except Exception:  # noqa: BLE001 - never fail the caller on metadata
        pass
    return saved


__all__ = [
    "ADAPTERS",
    "from_defensive",
    "from_password_brute",
    "from_password_crack",
    "from_recon",
    "from_scan",
    "from_webapp",
    "persist_results",
    "results_to_findings",
]
