"""Engagement scope enforcement (Phase 1b of the findings spine).

One scope file defines what SentinelsX is authorised to touch; every
target-taking command (scan, webapp, recon, password) can enforce it with a
``--scope PATH`` flag, and :mod:`sentinelsx.cli.commands.scope_cmd` offers a
standalone ``check`` action.

File format (YAML)::

    project: client-x internal audit   # optional, informational
    expires: "2026-12-31"              # optional ISO date; past due = refuses all
    include:
      - 192.168.1.0/24                 # CIDR
      - scanme.example.com             # exact host
      - "*.example.com"                # apex + every subdomain of example.com
    exclude:
      - 192.168.1.55                   # wins over include (e.g. .55 is broken)

Semantics (kept deliberately simple and pure - nothing is resolved over DNS):

* CIDR entries match any target **IP** inside the network; a CIDR *target*
  matches when the whole block is contained in an included one.
* Bare host entries match exactly.
* ``*.example.com`` matches ``example.com`` itself **and** any subdomain.
* URL (and ``host:port``) targets are reduced to their host before matching.
* ``exclude`` always wins over ``include``.
* Without ``--scope``, commands are not restricted (opt-in enforcement).
"""

from __future__ import annotations

import ipaddress
from datetime import date
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

#: Expected wildcard prefix for "apex + all subdomains" entries.
_WILDCARD = "*."

#: Template written by ``sentinelsx scope template``.
TEMPLATE = """\
# SentinelsX engagement scope (see sentinelsx.core.scope for the full rules)
project: my engagement
# expires: "2027-01-31"          # optional: after this date everything is refused
include:
  - 192.168.1.0/24                # CIDR block
  - scanme.example.com            # exact host
  - "*.example.com"               # apex + all subdomains of example.com
exclude:
  - 192.168.1.55                  # excluded even inside an included block
"""


class ScopeError(ValueError):
    """A scope file could not be loaded/parsed (or has expired)."""


class ScopeViolation(PermissionError):
    """A target is outside the declared engagement scope."""


def _host_of(target: str) -> str:
    """Reduce any accepted target spelling to a bare hostname.

    Accepts URLs (``http://host:8080``), ``host:port`` and plain hostnames;
    IP/CIDR strings reduce to their leading IP. Returns ``""`` when nothing
    usable can be extracted (empty input).
    """
    value = str(target).strip()
    if not value:
        return ""
    if "://" not in value:
        value = f"http://{value}"  # scheme-less hosts and host:port
    host = urlparse(value).hostname or ""
    return str(host).lower()


def _as_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _as_network(value: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError:
        return None


class Scope:
    """An include/exclude authority checked against individual targets."""

    def __init__(
        self,
        include: list[str] | None = None,
        exclude: list[str] | None = None,
        project: str = "",
        expires: str | None = None,
    ) -> None:
        self.project = project
        self.include = [self._norm(entry) for entry in (include or [])]
        self.exclude = [self._norm(entry) for entry in (exclude or [])]
        if not self.include:
            raise ScopeError("scope has no include entries - nothing is authorised")
        self.expires = self._parse_expires(expires)
        self.path: str | Path | None = None

    # -- construction -------------------------------------------------------

    @staticmethod
    def _norm(entry: Any) -> str:
        """Normalise one scope entry: URLs become hosts, everything is
        trimmed and lower-cased; CIDR notation is preserved."""
        text = str(entry).strip()
        if not text:
            return ""
        if "://" in text:
            host = _host_of(text)
            if host:
                return host
        return text.lower()

    @staticmethod
    def _parse_expires(expires: str | None) -> date | None:
        if not expires:
            return None
        try:
            parsed = date.fromisoformat(str(expires))
        except ValueError as exc:
            raise ScopeError(f"invalid expires date {expires!r}: {exc}") from exc
        if parsed < date.today():
            raise ScopeError(
                f"scope expired on {parsed.isoformat()} - renew the engagement file"
            )
        return parsed

    @classmethod
    def from_dict(cls, data: Any) -> "Scope":
        """Build from a parsed YAML mapping."""
        if not isinstance(data, dict):
            raise ScopeError("scope file must be a YAML mapping")
        return cls(
            include=data.get("include") or [],
            exclude=data.get("exclude") or [],
            project=str(data.get("project", "")),
            expires=data.get("expires"),
        )

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        """Load and validate a scope file."""
        scope_path = Path(path)
        try:
            text = scope_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ScopeError(f"scope file not readable: {scope_path} ({exc})") from exc
        try:
            data = yaml.safe_load(text) or {}
        except yaml.YAMLError as exc:
            raise ScopeError(f"scope file is not valid YAML: {exc}") from exc
        scope = cls.from_dict(data)
        scope.path = scope_path
        return scope

    # -- checking -----------------------------------------------------------

    @staticmethod
    def _entries_match(
        host: str,
        entries: list[str],
        target_net: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None,
        for_include: bool = True,
    ) -> str | None:
        """Return the first entry matching *host*, or ``None``.

        When *target_net* is given the *target* itself is a CIDR range.  Such a
        range is only authorised by an include entry that **fully contains**
        it - a range larger than the authorised one is never covered.  Exclude
        entries work the other way round: they match when they overlap the
        target range.
        """
        ip = _as_ip(host)
        for entry in entries:
            if entry.startswith(_WILDCARD):
                base = entry[len(_WILDCARD) :]
                if host == base or host.endswith("." + base):
                    return entry
                continue
            if "/" in entry:
                network = _as_network(entry)
                if network is not None:
                    if target_net is not None:
                        # The target is a range: only full containment counts.
                        if target_net.version != network.version:
                            continue
                        if for_include:
                            if isinstance(
                                target_net, ipaddress.IPv4Network
                            ) and isinstance(network, ipaddress.IPv4Network):
                                if target_net.subnet_of(network):
                                    return entry
                            elif isinstance(
                                target_net, ipaddress.IPv6Network
                            ) and isinstance(network, ipaddress.IPv6Network):
                                if target_net.subnet_of(network):
                                    return entry
                        elif target_net.overlaps(network):
                            return entry
                        continue
                    # Both membership and containment need matching families.
                    if (
                        ip is not None
                        and ip.version == network.version
                        and ip in network
                    ):
                        return entry
                    continue
                # not a valid CIDR - fall through to exact matching
            if target_net is not None:
                entry_ip = _as_ip(entry)
                if entry_ip is not None and entry_ip.version == target_net.version:
                    if for_include:
                        # A single host only covers a single-host target.
                        if (
                            target_net.num_addresses == 1
                            and target_net.network_address == entry_ip
                        ):
                            return entry
                    elif entry_ip in target_net:
                        return entry
                continue
            if host == entry:
                return entry
        return None

    def allows(self, target: str) -> tuple[bool, str]:
        """Check *target* (IP, CIDR, hostname or URL).

        Returns:
            ``(True, reason)`` when authorised, ``(False, reason)`` otherwise.
        """
        raw = str(target).strip()
        host = _host_of(raw) or raw
        # A CIDR target keeps its network so containment can be evaluated;
        # plain hosts are matched by membership.
        target_net = _as_network(raw) if "/" in raw else None
        if self.expires is not None and self.expires < date.today():
            # defense in depth; load() already refuses past-due files
            return False, f"scope expired on {self.expires.isoformat()}"
        hit_exclude = self._entries_match(
            host, self.exclude, target_net=target_net, for_include=False
        )
        if hit_exclude:
            return False, f"excluded by scope entry {hit_exclude!r}"
        hit_include = self._entries_match(
            host, self.include, target_net=target_net, for_include=True
        )
        if hit_include:
            return True, f"matches include entry {hit_include!r}"
        if target_net is not None:
            return False, (
                f"target range {raw!r} is not fully contained in any authorised "
                f"range (scope includes: {', '.join(self.include) or '(empty)'})"
            )
        return False, (
            f"no include rule matches {raw!r} "
            f"(scope includes: {', '.join(self.include) or '(empty)'})"
        )

    def enforce(self, target: str) -> None:
        """Raise :class:`ScopeViolation` unless *target* is authorised."""
        allowed, reason = self.allows(target)
        if not allowed:
            label = f"scope for {self.project!r}: " if self.project else "scope: "
            raise ScopeViolation(f"{label}{reason}")


def _hardened_mode() -> bool:
    """Hardened mode refutes unsigned scope files (engagement required)."""
    import os

    return os.environ.get("SENTINELSX_REQUIRE_ENGAGEMENT", "").strip().lower() in (
        "1",
        "true",
        "yes",
    )


def enforce_scope(scope_path: str | None, target: str) -> None:
    """Convenience wrapper for CLI commands.

    With *scope_path* unset this is a no-op (opt-in enforcement); otherwise a
    scope file is loaded and :meth:`Scope.enforce` runs on *target*.

    **Hardened mode** (``SENTINELSX_REQUIRE_ENGAGEMENT=1``): running without
    ``--scope`` raises :class:`ScopeViolation`; passing a scope file that is
    not a *signed engagement* (:func:`sentinelsx.core.engagement.load_signed_scope`)
    raises :class:`ScopeError`. This turns scope enforcement from opt-in into
    mandatory, tamper-evident policy.
    """
    if _hardened_mode():
        from .engagement import load_signed_scope

        if not scope_path:
            raise ScopeViolation(
                "hardened mode is active (SENTINELSX_REQUIRE_ENGAGEMENT): "
                "pass --scope with a signed engagement "
                "(create one with `sentinelsx scope sign`)"
            )
        # The signed scope is verified *and* enforced from the same object -
        # re-reading the file would allow a swap between the two steps.
        load_signed_scope(scope_path).enforce(target)
        return
    if not scope_path:
        return
    Scope.load(scope_path).enforce(target)
