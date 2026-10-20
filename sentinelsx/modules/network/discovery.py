"""Host discovery for the network module (``nmap -sn`` equivalent, native).

Given an IP, a CIDR network or a hostname-resolvable target, determines
which live IPs respond using up to three independent methods:

* **TCP ping** - small SYN-less connect probes to common ports
  (works without any privileges on every platform)
* **ICMP echo** - raw ICMP ping (needs admin/root, degrades gracefully)
* **ARP** - layer-2 neighbour discovery (same-broadcast-domain only,
  needs admin/root, degrades gracefully)

Results are returned as ``{"ip", "hostname", "mac", "rtt", "methods"}``
records, sorted by IP. The union of methods reports a host alive once;
per-host the fastest successful RTT is kept.
"""

from __future__ import annotations

import socket
import time
from ipaddress import AddressValueError, IPv4Address, IPv4Network, ip_network
from typing import Any

from ...core.audit import log_event
from ...core.utils import normalize_target, validate_host
from .timing import get_timing

#: Default TCP ping ports (nmap uses 443,80 nowhere famous-safe similar).
DEFAULT_TCP_PING_PORTS = (443, 80, 22, 445)

#: Quiet neighbours: reverse-lookup fails often; we try once per host.
_REVERSE_DNS = True


def expand_targets(target: str) -> list[str]:
    """Expand *target* (single IP, CIDR, hostname or URL) to IP strings.

    URLs are stripped to their bare host first (``https://example.com/x``
    discovers ``example.com``); hostnames are resolved to their IP
    addresses (all A records, capped at 8) so ARP/ICMP sweeps and the
    alive-report stay IP-based. Unresolvable names come back as the bare
    hostname (TCP ping still resolves at connect time). A CIDR guard
    rejects networks larger than 4096 hosts (accidental /0-style sweeps).
    """
    target = normalize_target(str(target).strip())
    try:
        network = ip_network(target, strict=False)
        if network.num_addresses > 4096:
            raise ValueError(
                f"network {network} too large for discovery "
                f"({network.num_addresses} addresses; limit 4096)"
            )
        return [str(ip) for ip in network.hosts()] or [str(network.network_address)]
    except ValueError as exc:
        # Not a network/CIDR: fall back to a single host (hostname or IP).
        try:
            host = validate_host(target)
        except ValueError:
            raise ValueError(f"invalid discovery target {target!r}: {exc}") from None
        resolved = _resolve_host_ips(host)
        return resolved or [host]


def _resolve_host_ips(host: str, limit: int = 8) -> list[str]:
    """Resolve *host* to its IPv4 addresses (empty when it will not resolve)."""
    try:
        infos = socket.getaddrinfo(host, None, family=socket.AF_INET)
    except (OSError, ValueError):
        return []
    addrs = sorted({str(info[4][0]) for info in infos})
    return addrs[:limit]


def discover(
    target: str,
    methods: tuple[str, ...] = ("tcp", "icmp", "arp"),
    tcp_ports: tuple[int, ...] = DEFAULT_TCP_PING_PORTS,
    timing: int | None = None,
) -> dict[str, Any]:
    """Discover live hosts in *target* (IP/CIDR) and return a report dict.

    Args:
        target: Single IP, CIDR network or hostname.
        methods: Subset of ``("tcp", "icmp", "arp")``; unavailable
            privileged methods are skipped with a note.
        tcp_ports: Ports for the TCP ping method.
        timing: 0-5 template controlling parallelism/timeouts (see
            :mod:`.timing`).

    Returns:
        ``{"target", "alive": [...], "scanned": int, "duration": float,
        "notes": [...]}``.
    """
    profile = get_timing(timing)
    ips = expand_targets(target)
    notes: list[str] = []
    methods = tuple(method.lower() for method in methods)
    if "arp" in methods and not _is_local_network(ips):
        notes.append("ARP restricted to local broadcast domains; skipped")
        methods = tuple(m for m in methods if m != "arp")

    alive: dict[str, dict[str, Any]] = {}

    if "tcp" in methods:
        _tcp_sweep(ips, tcp_ports, profile, alive, notes)
    if "icmp" in methods:
        _icmp_sweep(ips, profile, alive, notes)
    if "arp" in methods:
        _arp_sweep(ips, profile, alive, notes)

    for ip in alive:
        if _REVERSE_DNS:
            alive[ip]["hostname"] = _reverse_lookup(ip)

    records = sorted(alive.values(), key=lambda r: _sort_key(r["ip"]))
    log_event(
        "operator",
        "scan.discover",
        f"target={target} alive={len(records)} methods={'+'.join(methods)}",
    )
    return {
        "target": str(target),
        "alive": records,
        "scanned": len(ips),
        "duration": 0.0,
        "notes": notes,
    }


def _sort_key(ip: str) -> tuple:
    """Sort key that tolerates a hostname entry among resolved IPs."""
    try:
        return (0, IPv4Address(ip), "")
    except (AddressValueError, ValueError):
        return (1, ip, "")


def _is_local_network(ips: list[str]) -> bool:
    """Cheap heuristic: is the first address in our own /24?"""
    try:
        probe = IPv4Address(ips[0])
    except (AddressValueError, IndexError):
        return False
    local = _local_addresses()
    for address in local:
        try:
            if probe in IPv4Network(f"{address}/24", strict=False):
                return True
        except ValueError:
            continue
    return False


def _local_addresses() -> list[str]:
    """Best-effort list of local interface addresses (route lookup only)."""
    addresses: list[str] = []
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("203.113.0.1", 80))  # no traffic, just route lookup
            addresses.append(sock.getsockname()[0])
    except OSError:
        pass
    return addresses


def _tcp_sweep(
    ips: list[str],
    ports: tuple[int, ...],
    profile,
    alive: dict,
    notes: list[str],
) -> None:
    """Connect-based ping of *ips* (no privileges needed)."""
    from concurrent.futures import ThreadPoolExecutor, as_completed

    def _ping(ip: str, port: int) -> tuple[str, float] | None:
        start = time.perf_counter()
        try:
            with socket.create_connection((ip, port), timeout=profile.timeout):
                return ip, (time.perf_counter() - start) * 1000.0
        except OSError:
            return None

    max_workers = min(profile.max_workers, len(ips) * len(ports))
    with ThreadPoolExecutor(max_workers=max(1, max_workers)) as pool:
        futures = [pool.submit(_ping, ip, port) for ip in ips for port in ports]
        for future in as_completed(futures):
            hit = future.result()
            if hit is None:
                continue
            ip, rtt = hit
            record = alive.setdefault(
                ip, {"ip": ip, "hostname": "", "mac": "", "rtt": rtt, "methods": []}
            )
            record["rtt"] = min(record["rtt"], rtt)
            if "tcp-ping" not in record["methods"]:
                record["methods"].append("tcp-ping")


def _icmp_sweep(ips: list[str], profile, alive: dict, notes: list[str]) -> None:
    """ICMP echo sweep via scapy (graceful skip without privileges)."""
    try:
        import scapy.all as scapy

        scapy.conf.verb = 0
    except ImportError:
        notes.append("ICMP ping unavailable (scapy not installed)")
        return

    def _ping(ip: str):
        try:
            start = time.perf_counter()
            reply = scapy.sr1(
                scapy.IP(dst=ip) / scapy.ICMP(),
                timeout=profile.timeout,
                verbose=0,
            )
            if reply is not None and reply.haslayer(scapy.ICMP):
                rtt = (time.perf_counter() - start) * 1000.0
                return ip, rtt
        except (scapy.Scapy_Exception, PermissionError, OSError):
            return None
        return None

    for ip in ips:
        result = _ping(ip)
        if result is None:
            continue
        ip, rtt = result
        record = alive.setdefault(
            ip, {"ip": ip, "hostname": "", "mac": "", "rtt": rtt, "methods": []}
        )
        record["rtt"] = min(record["rtt"], rtt)
        record["methods"].append("icmp")


def _arp_sweep(ips: list[str], profile, alive: dict, notes: list[str]) -> None:
    """ARP neighbour discovery via scapy (same-broadcast-domain hosts only)."""
    try:
        import scapy.all as scapy

        scapy.conf.verb = 0
    except ImportError:
        notes.append("ARP discovery unavailable (scapy not installed)")
        return
    privileged = True
    for ip in ips:
        try:
            response = scapy.sr1(
                scapy.ARP(pdst=ip),
                timeout=profile.timeout,
                verbose=0,
            )
        except Exception:  # noqa: BLE001 - a bad probe entry must not kill the sweep (scapy raises custom types for bad pdst)
            if privileged:
                notes.append("ARP needs admin/root privileges; skipped")
                privileged = False
            continue
        if response is None or not response.getlayer(scapy.ARP).psrc:
            continue
        record = alive.setdefault(
            ip,
            {
                "ip": ip,
                "hostname": "",
                "mac": response.hwsrc,
                "rtt": 0.0,
                "methods": [],
            },
        )
        if not record.get("mac"):
            record["mac"] = response.hwsrc
        if "arp" not in record["methods"]:
            record["methods"].append("arp")


def _reverse_lookup(ip: str) -> str:
    """Best-effort PTR lookup (timing-safe, never raises)."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, OSError):
        return ""


__all__ = ["DEFAULT_TCP_PING_PORTS", "discover", "expand_targets"]
