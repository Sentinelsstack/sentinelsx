"""Native network scanner for SentinelsX (NMAP-like).

Implements TCP connect, TCP SYN, TCP ACK and UDP scans without requiring the
NMAP binary. TCP connect scanning uses raw sockets (works without privileges);
the SYN/ACK/UDP modes use scapy and therefore need raw-socket access (root on
Linux, Npcap on Windows) - a helpful message is emitted otherwise.

Also provides basic version detection (banner grabbing) and a heuristic OS
fingerprint based on the SYN-ACK TTL and TCP window size.
"""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, List, Optional

from ...core.config import Config
from ...core.utils import parse_port_spec, validate_host

#: Fallback timing values when no Config is available.
_DEFAULT_CONNECT_TIMEOUT = 1.0
_DEFAULT_MAX_WORKERS = 100

#: Common TCP ports mapped to service names (used when no banner is read).
_SERVICE_HINTS = {
    20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp",
    53: "domain", 80: "http", 110: "pop3", 111: "rpcbind", 143: "imap",
    443: "https", 445: "microsoft-ds", 465: "smtps", 587: "smtp",
    993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle",
    3306: "mysql", 3389: "ms-wbt-server", 5432: "postgresql",
    5900: "vnc", 6379: "redis", 8080: "http-proxy", 8443: "https-alt",
    9200: "elasticsearch", 27017: "mongod",
}

#: HTTP probes used for banner/version detection on web ports.
_HTTP_PROBE = b"GET / HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n"


def scan(
    target: str,
    ports: str = "1-1000",
    scan_type: str = "connect",
    timeout: Optional[float] = None,
    max_workers: Optional[int] = None,
    version_detect: bool = False,
    os_fingerprint: bool = False,
) -> Dict:
    """Run a scan against *target* and return the raw result dict.

    Args:
        target: IP address or hostname.
        ports: Port specification (``"1-1000"``, ``"22,80,443"``, ...).
        scan_type: One of ``connect``, ``syn``, ``ack``, ``udp``.
        timeout: Per-probe timeout in seconds (falls back to config).
        max_workers: Parallel probe workers (falls back to config).
        version_detect: Grab banners on open TCP ports.
        os_fingerprint: Heuristic OS guess via SYN-ACK TTL/window.

    Returns:
        A dict with ``target``, ``scan_type``, ``ports`` (list of
        ``{"port", "state", "service", "banner"}``), optional ``os`` info and
        timing metadata.

    Raises:
        ValueError: If the target or port specification is invalid.
    """
    host = validate_host(target)
    port_set = parse_port_spec(ports)
    scan_type = _normalise_scan_type(scan_type)

    cfg = Config()
    timeout = timeout if timeout is not None else float(
        cfg.get("network.scan.connect_timeout", _DEFAULT_CONNECT_TIMEOUT)
    )
    max_workers = max_workers if max_workers is not None else int(
        cfg.get("network.scan.max_workers", _DEFAULT_MAX_WORKERS)
    )

    started = time.time()
    if scan_type == "connect":
        results = _tcp_connect_scan(host, port_set, timeout, max_workers)
    elif scan_type == "syn":
        results = _tcp_flag_scan(host, port_set, "S", timeout)
    elif scan_type == "ack":
        results = _tcp_flag_scan(host, port_set, "A", timeout)
    elif scan_type == "udp":
        results = _udp_scan(host, port_set, timeout, max_workers)
    else:  # pragma: no cover - guarded by _normalise_scan_type
        raise ValueError(f"unsupported scan type: {scan_type}")

    if version_detect:
        for port in results:
            if port["state"] in ("open", "unfiltered") and port["banner"] == "":
                port["banner"] = _grab_banner(host, port["port"], timeout)
        _infer_services(results)

    raw: Dict = {
        "target": host,
        "scan_type": scan_type,
        "ports": results,
        "started_at": _iso_time(started),
        "finished_at": _iso_time(),
        "duration": round(time.time() - started, 3),
    }
    if os_fingerprint:
        raw["os"] = _fingerprint_os(host, timeout)
    return raw


def _normalise_scan_type(scan_type: str) -> str:
    st = (scan_type or "").strip().lower()
    aliases = {
        "tcp": "connect",
        "connect": "connect",
        "syn": "syn",
        "half-open": "syn",
        "ack": "ack",
        "udp": "udp",
    }
    if st not in aliases:
        raise ValueError(
            f"invalid scan type {scan_type!r} (choose connect, syn, ack, udp)"
        )
    return aliases[st]


def _tcp_connect_scan(
    host: str,
    ports: set,
    timeout: float,
    max_workers: int,
) -> List[Dict]:
    """Full TCP handshake against each port (no privileges required)."""
    results: List[Dict] = []

    def _probe(port: int) -> Dict:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        state = "closed"
        try:
            if sock.connect_ex((host, port)) == 0:
                state = "open"
        except OSError:
            pass
        finally:
            sock.close()
        return _port_entry(port, state)

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(_probe, p) for p in sorted(ports)]
        for future in as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda r: r["port"])
    return results


def _tcp_flag_scan(host: str, ports: set, flags: str, timeout: float) -> List[Dict]:
    """scapy-based single-flag scan (SYN or ACK).

    SYN: SA reply => open; RST => closed; no reply => filtered.
    ACK: RST reply => unfiltered; no reply => filtered.
    """
    scapy = _require_scapy()
    results: List[Dict] = []
    for port in sorted(ports):
        try:
            reply = scapy.sr1(
                scapy.IP(dst=host) / scapy.TCP(dport=port, flags=flags),
                timeout=timeout,
                verbose=0,
            )
            state = "filtered"
            if reply is None:
                state = "filtered"
            elif reply.haslayer(scapy.TCP):
                tcp = reply[scapy.TCP]
                if flags == "A":
                    if tcp.flags == 0x04:  # RST
                        state = "unfiltered"
                else:  # SYN
                    if tcp.flags == 0x12:  # SA
                        state = "open"
                    elif tcp.flags == 0x04:  # RST
                        state = "closed"
            results.append(_port_entry(port, state))
        except PermissionError:
            raise PermissionError(
                "SYN/ACK scans need raw sockets: run with administrator/root "
                "privileges (on Windows, install Npcap and run as admin)."
            ) from None
        except ValueError as exc:
            raise PermissionError(
                "scapy cannot send raw packets on this system: install Npcap "
                "and run with administrator/root privileges."
            ) from exc
        except (scapy.Scapy_Exception, OSError):
            results.append(_port_entry(port, "filtered"))
    return results


def _udp_scan(host: str, ports: set, timeout: float, max_workers: int) -> List[Dict]:
    """UDP scan: ICMP port-unreachable => closed; otherwise open|filtered."""
    scapy = _require_scapy()
    results: List[Dict] = []

    def _probe(port: int) -> Dict:
        try:
            reply = scapy.sr1(
                scapy.IP(dst=host) / scapy.UDP(dport=port),
                timeout=timeout,
                verbose=0,
            )
            state = "open|filtered"
            if reply is not None and reply.haslayer(scapy.ICMP):
                icmp = reply[scapy.ICMP]
                if icmp.type == 3 and icmp.code == 3:  # port unreachable
                    state = "closed"
            return _port_entry(port, state)
        except PermissionError:
            raise PermissionError(
                "UDP scans need raw sockets: run with administrator/root "
                "privileges (on Windows, install Npcap and run as admin)."
            ) from None
        except (scapy.Scapy_Exception, OSError, ValueError):
            return _port_entry(port, "open|filtered")

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(_probe, p) for p in sorted(ports)]
        for future in as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda r: r["port"])
    return results


def _port_entry(port: int, state: str) -> Dict:
    return {
        "port": port,
        "state": state,
        "service": _SERVICE_HINTS.get(port, ""),
        "banner": "",
    }


def _grab_banner(host: str, port: int, timeout: float) -> str:
    """Connect and read a short banner, using an HTTP probe on web ports."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            if port in (80, 443, 8080, 8443, 8000):
                sock.sendall(_HTTP_PROBE % host.encode("ascii", "ignore"))
            else:
                sock.sendall(b"\r\n")
            sock.settimeout(timeout)
            data = sock.recv(4096)
            return data.decode("utf-8", "ignore").strip()[:512]
    except (OSError, socket.timeout):
        return ""


def _infer_services(results: List[Dict]) -> None:
    """Fill the ``service`` field from the banner when it was empty."""
    for entry in results:
        banner = entry["banner"].lower()
        if not entry["service"] and banner:
            for key, service in (
                ("ssh-2.0", "ssh"), ("220", "ftp"), ("220 ", "smtp"),
                ("+ok", "pop3"), ("* ok", "imap"), ("http/", "http"),
                ("server:", "http"), ("220-", "smtp"),
            ):
                if key in banner:
                    entry["service"] = service
                    break


def _fingerprint_os(host: str, timeout: float) -> Optional[Dict]:
    """Heuristic OS guess from a SYN-ACK's TTL and TCP window size."""
    scapy = _require_scapy()
    try:
        reply = scapy.sr1(
            scapy.IP(dst=host) / scapy.TCP(dport=443, flags="S"),
            timeout=timeout,
            verbose=0,
        )
        if reply is None or not reply.haslayer(scapy.TCP):
            return None
        tcp = reply[scapy.TCP]
        if tcp.flags != 0x12:
            return None
        ttl = reply[scapy.IP].ttl
        window = tcp.window
        guess = _os_guess(ttl, window)
        return {
            "guess": guess,
            "ttl": ttl,
            "window": window,
            "confidence": 0.6 if guess else 0.0,
        }
    except (scapy.Scapy_Exception, PermissionError, OSError, ValueError):
        return None


def _os_guess(ttl: int, window: int) -> str:
    """Map an observed TTL/window pair to a rough OS family."""
    if ttl <= 64:
        family = "Linux/Unix-like (initial TTL 64)"
    elif ttl <= 128:
        family = "Windows (initial TTL 128)"
    else:
        family = "Unix/network device (high initial TTL)"
    hints = []
    if window == 5840:
        hints.append("commonly Linux")
    elif window == 64240:
        hints.append("commonly Windows")
    elif window == 65535:
        hints.append("commonly Linux/FreeBSD")
    return family + ("; " + hints[0] if hints else "")


def _require_scapy():
    """Lazily import scapy (the module must import without it)."""
    try:
        import scapy.all as scapy

        scapy.conf.verb = 0
        return scapy
    except ImportError as exc:  # pragma: no cover - dependency missing
        raise ImportError(
            "scapy is required for SYN/ACK/UDP scans: pip install scapy"
        ) from exc


def _iso_time(epoch: Optional[float] = None) -> str:
    from datetime import datetime, timezone

    dt = datetime.fromtimestamp(epoch, timezone.utc) if epoch else datetime.now(timezone.utc)
    return dt.isoformat()


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    import json

    res = scan("127.0.0.1", "22,80,443", scan_type="connect", timeout=1.0)
    print(json.dumps(res, indent=2))