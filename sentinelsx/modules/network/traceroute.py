"""Native traceroute for the network module (``nmap --traceroute`` style).

Walks TTL values using TCP SYN probes to a well-known open port (443 by
default), recording each hop from the ICMP time-exceeded replies. TCP
probes bypass most ICMP-filters that block classic UDP traceroutes and
require no privileges beyond scapy raw-socket access (Npcap on Windows).

Hop records match the nmap-backend shape (``{"ttl", "ipaddr", "rtt",
"host"}``) so the CLI renders both identically.
"""

from __future__ import annotations

import socket
import time
from typing import Any

from ...core.audit import log_event
from ...core.utils import validate_host

#: TTL ceiling for one trace.
MAX_HOPS = 30

#: Destination TCP port used for the probes (assumed reachable).
DEFAULT_PORT = 443

#: Per-probe timeout seconds.
DEFAULT_TIMEOUT = 2.0


def traceroute(
    target: str,
    port: int = DEFAULT_PORT,
    timeout: float = DEFAULT_TIMEOUT,
    max_hops: int = MAX_HOPS,
) -> dict[str, Any]:
    """Trace the hop path to *target* over TCP SYN probes.

    Args:
        target: Destination IP/hostname (validated).
        port: Destination TCP port for the probes.
        timeout: Per-probe timeout in seconds.
        max_hops: TTL ceiling (default 30).

    Returns:
        ``{"target", "port", "hops": [...], "reached": bool}`` with hop
        dicts ``{"ttl", "ipaddr", "rtt", "host"}``.
    """
    host = validate_host(target)
    log_event("operator", "scan.traceroute", f"target={host} port={port}")

    hops: list[dict[str, Any]] = []
    reached = False
    for ttl in range(1, max_hops + 1):
        done, hop = _probe_ttl(host, port, ttl, timeout)
        if hop is not None:
            hops.append(hop)
        if done:
            reached = True
            break

    return {
        "target": host,
        "port": port,
        "hops": hops,
        "reached": reached,
    }


def _resolve_hostname(ip: str) -> str:
    """Best-effort reverse lookup (never raises)."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, OSError):
        return ""


def _probe_ttl(
    host: str, port: int, ttl: int, timeout: float
) -> tuple[bool, dict | None]:
    """Send one probe at TTL *ttl*.

    Returns ``(reached_target, hop_record_or_None)``.
    """
    try:
        import scapy.all as scapy

        scapy.conf.verb = 0
    except ImportError as exc:  # pragma: no cover - scapy is a hard dep
        raise RuntimeError("traceroute requires scapy: pip install scapy") from exc

    try:
        start = time.perf_counter()
        reply = scapy.sr1(
            scapy.IP(dst=host, ttl=ttl) / scapy.TCP(dport=port, flags="S"),
            timeout=timeout,
            verbose=0,
        )
        rtt = (time.perf_counter() - start) * 1000.0
    except PermissionError as exc:
        raise PermissionError(
            "traceroute needs raw sockets: run with administrator/root "
            "privileges (on Windows, install Npcap and run as admin)."
        ) from exc
    except (scapy.Scapy_Exception, OSError, ValueError):
        return False, None

    if reply is None:
        # silent hop - do not fabricate a record; nmap shows * here, but for
        # the structured dict we simply skip silent TTLs.
        return False, None

    ipaddr = getattr(reply[scapy.IP], "src", "") if reply.haslayer(scapy.IP) else ""
    reached = ipaddr == host if ipaddr else False
    if reply.haslayer(scapy.ICMP) and reply[scapy.ICMP].type == 11:
        kind = "time-exceeded"  # intermediate hop
    elif reply.haslayer(scapy.TCP):
        kind = "syn-ack" if reply[scapy.TCP].flags == 0x12 else "rst"
        reached = reached or True  # final hop answered
    else:
        kind = "other"
    record = {
        "ttl": ttl,
        "ipaddr": ipaddr,
        "rtt": round(rtt, 2),
        "host": _resolve_hostname(ipaddr) if ipaddr else "",
        "type": kind,
    }
    return reached, record


__all__ = ["DEFAULT_PORT", "MAX_HOPS", "traceroute"]
