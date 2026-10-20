"""High-level :class:`Recon` facade combining all recon sub-modules.

Returns a single structured JSON-serialisable result so the CLI, reporting
and automation layers share one interface.
"""

from __future__ import annotations

from typing import Any

from ...core.utils import validate_host
from .dns import resolve_records
from .subdomains import active_enumeration, passive_enumeration, zone_transfer
from .tech_detect import detect
from .whois import lookup


class Recon:
    """Combines passive/active recon into one coordinated pass.

    Example::

        recon = Recon()
        result = recon.run("example.com", passive=True, dns=True, whois=True)

    Each capability can be enabled independently; failed sub-steps are
    captured under ``"errors"`` instead of aborting the whole run.
    """

    def __init__(self, **options: Any) -> None:
        self.options = dict(options)

    def run(self, target: str, **options: Any) -> dict[str, Any]:
        """Run the requested recon techniques against *target*.

        Args:
            target: An IP address or domain name (validated).
            options: Any of ``passive``, ``active``, ``dns``, ``whois``,
                ``zone_transfer``, ``tech``, ``wordlist_path``. Defaults to
                enabling ``passive``, ``dns`` and ``whois``.

        Returns:
            A dict with ``target``, per-technique result keys and ``errors``.
        """
        target = validate_host(target)
        opts = {**self.options, **options}
        passive = opts.get("passive", True)
        active = bool(opts.get("active"))
        do_dns = opts.get("dns", True)
        do_whois = opts.get("whois", True)
        zone = bool(opts.get("zone_transfer"))
        tech_url = opts.get("tech")
        wordlist = opts.get("wordlist_path")
        dns_security = bool(opts.get("dns_security"))

        result: dict[str, Any] = {"target": target, "errors": []}

        if passive:
            try:
                result["subdomains_passive"] = sorted(passive_enumeration(target))
            except Exception as exc:  # noqa: BLE001 - report, don't abort
                result["errors"].append(f"passive_enumeration: {exc}")

        if active:
            try:
                result["subdomains_active"] = sorted(
                    active_enumeration(target, wordlist_path=wordlist)
                )
            except Exception as exc:  # noqa: BLE001
                result["errors"].append(f"active_enumeration: {exc}")

        if zone:
            try:
                result["zone_transfer"] = zone_transfer(target)
            except Exception as exc:  # noqa: BLE001
                result["errors"].append(f"zone_transfer: {exc}")

        if do_dns:
            try:
                result["dns"] = resolve_records(target)
            except Exception as exc:  # noqa: BLE001
                result["errors"].append(f"dns: {exc}")

        if dns_security:
            try:
                from .dns_security import dns_security_report

                result["dns_security"] = dns_security_report(target)
            except Exception as exc:  # noqa: BLE001
                result["errors"].append(f"dns_security: {exc}")

        if do_whois:
            try:
                result["whois"] = lookup(target)
            except Exception as exc:  # noqa: BLE001
                result["errors"].append(f"whois: {exc}")

        if tech_url:
            try:
                result["technologies"] = detect(tech_url)
            except Exception as exc:  # noqa: BLE001
                result["errors"].append(f"tech_detect: {exc}")

        return result

    # -- convenience shortcuts ----------------------------------------------

    def passive(self, domain: str) -> list:
        """Return only the passively-discovered subdomains."""
        return sorted(passive_enumeration(domain))

    def active(self, domain: str, wordlist_path: str | None = None) -> list:
        """Return only the actively-discovered (resolving) subdomains."""
        return sorted(active_enumeration(domain, wordlist_path=wordlist_path))

    def dns(self, domain: str) -> dict:
        """Return only the DNS records for *domain*."""
        return resolve_records(domain)
