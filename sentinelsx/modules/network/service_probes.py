"""Lightweight service probes ("scripts" equivalent, native).

A registry of small, read-only protocol probes that run against open
ports after a scan - the same role nmap's default NSE scripts play, with
no external binary. Categories:

* ``default``/``safe``/``info`` - all bundled probes (they are safe:
  single requests, no brute force, no state changes)

Bundled probes: HTTP response headers, HTTPS/TLS certificate details,
SSH banner, FTP anonymous-login check, SMTP capabilities, Redis PING,
MySQL handshake version and VNC RFB banner.

Every probe returns the same ``script`` dict shape used by the nmap
backend (``{"port", "id", "output"}``) so the CLI renders both backends
identically.
"""

from __future__ import annotations

import socket
import ssl
import time
from typing import Callable

from ...core.audit import log_event

#: Read timeout for probe sockets.
DEFAULT_TIMEOUT = 3.0

#: User-visible probe id -> implementation.
PROBE_REGISTRY: dict[str, str] = {}

#: Well-known ports -> probe ids (fallback when the scan service hint is empty).
_PORT_PROBES = {
    21: "ftp",
    22: "ssh",
    25: "smtp",
    80: "http",
    443: "https",
    465: "smtp",
    587: "smtp",
    6379: "redis",
    3306: "mysql",
    5900: "vnc",
    8008: "http",
    8080: "http",
    8443: "https",
}

#: Service-name hint -> probe id (from scan results, e.g. nmap or native).
_SERVICE_PROBES = {
    "http": "http",
    "https": "https",
    "http-alt": "http",
    "ssh": "ssh",
    "ftp": "ftp",
    "smtp": "smtp",
    "smtps": "smtp",
    "redis": "redis",
    "mysql": "mysql",
    "ms-sql-s": "mysql",
    "vnc": "vnc",
}

#: Public categories; everything here is read-only.
CATEGORIES = {"default", "safe", "info"}


def _register(pid: str):
    """Decorator registering a probe implementation under *pid*."""

    def decorator(fn):
        PROBE_REGISTRY[pid] = fn.__name__
        _IMPLEMENTATIONS[pid] = fn
        return fn

    return decorator


_IMPLEMENTATIONS: dict[str, Callable[..., str]] = {}


def _connect(host: str, port: int, timeout: float) -> socket.socket:
    """Open a TCP connection (single point for tests to patch)."""
    return socket.create_connection((host, port), timeout=timeout)


def _recv_line(sock: socket.socket, limit: int = 512) -> str:
    """Read one line from *sock* (best-effort, tolerant of EOF)."""
    data = b""
    while len(data) < limit:
        chunk = sock.recv(1)
        if not chunk:
            break
        data += chunk
        if data.endswith(b"\n"):
            break
    return data.decode("utf-8", "replace").rstrip("\r\n")


# -- probes --------------------------------------------------------------------


@_register("http")
def probe_http(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> str:
    """Fetch ``/`` and report notable response headers."""
    sock = _connect(host, port, timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(
            f"GET / HTTP/1.0\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode()
        )
        chunks: list[bytes] = []
        while True:
            try:
                chunk = sock.recv(4096)
            except (TimeoutError, OSError):
                break
            if not chunk:
                break
            chunks.append(chunk)
            if sum(map(len, chunks)) > 65536:
                break
    finally:
        sock.close()
    response = b"".join(chunks).decode("utf-8", "replace")
    lines = [line.rstrip() for line in response.split("\r\n")]
    status = next((line for line in lines if line.startswith("HTTP/")), "")
    headers: list[str] = []
    wanted = ("server", "x-powered-by", "content-type", "location", "www-authenticate")
    for line in lines[1:40]:
        lower = line.lower()
        if any(lower.startswith(w + ":") for w in wanted):
            headers.append(line)
    title = ""
    raw_lower = response.lower()
    if "<title>" in raw_lower:
        start = raw_lower.index("<title>") + len("<title>")
        end = raw_lower.find("</title>", start)
        if end > start:
            title = f"Title: {response[start:end].strip()[:120]}"
    interesting = "\n".join([status, *headers, title])
    return interesting.strip() or "no HTTP response"


@_register("https")
def probe_https(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> str:
    """TLS handshake: report protocol version, cipher and certificate expiry."""
    from datetime import datetime, timezone

    plain = _connect(host, port, timeout)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        sock = context.wrap_socket(plain, server_hostname=host)
    except (ssl.SSLError, OSError, TimeoutError) as exc:
        plain.close()
        return f"TLS handshake failed: {exc}"
    try:
        cipher = sock.cipher() or ("", "", "")
        text = [f"TLS version: {cipher[1]}", f"Cipher: {cipher[0]}"]
        expiry = _cert_expiry_from_context(sock)
        if expiry:
            text.append(f"Cert not-after: {expiry.strftime('%Y-%m-%d')}")
        days_left = (expiry - datetime.now(timezone.utc)).days if expiry else None
        if days_left is not None:
            if days_left < 0:
                text.append("Cert EXPIRED")
            else:
                text.append(f"Cert days remaining: {days_left}")
        return "\n".join(text)
    finally:
        sock.close()


def _cert_expiry_from_context(sock: ssl.SSLSocket):
    """Best-effort expiry extraction via a tiny scan for UTCTime in the DER."""
    from datetime import datetime, timezone

    try:
        der = sock.getpeercert(binary_form=True)
        if not der:
            return None
        stamps: list[datetime] = []
        i = 0
        while i < len(der) - 14:
            if der[i] == 0x17:  # UTCTime tag
                length = der[i + 1]
                raw = der[i + 2 : i + 2 + length]
                try:
                    stamp = datetime.strptime(
                        raw.decode("ascii")[:12], "%y%m%d%H%M%S"
                    ).replace(tzinfo=timezone.utc)
                    stamps.append(stamp)
                except (ValueError, UnicodeDecodeError):
                    pass
            i += 1
        return max(stamps) if stamps else None
    except Exception:  # noqa: BLE001 - probes must never crash a scan
        return None


@_register("ssh")
def probe_ssh(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> str:
    """Read the SSH identification banner."""
    sock = _connect(host, port, timeout)
    sock.settimeout(timeout)
    try:
        banner = _recv_line(sock)
    finally:
        sock.close()
    return banner if banner.startswith("SSH-") else "no SSH banner"


@_register("ftp")
def probe_ftp(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> str:
    """Report the FTP banner and whether anonymous login is permitted."""
    sock = _connect(host, port, timeout)
    sock.settimeout(timeout)
    try:
        banner = _recv_line(sock)
        if not banner.startswith("220"):
            return banner or "no FTP banner"
        sock.sendall(b"USER anonymous\r\n")
        reply = _recv_line(sock)
        if reply.startswith("230"):
            return f"{banner}\nAnonymous login ALLOWED"
        if reply.startswith("331"):
            sock.sendall(b"PASS sentinelsx@localhost\r\n")
            second = _recv_line(sock)
            if second.startswith("230"):
                return f"{banner}\nAnonymous login ALLOWED"
            return f"{banner}\nAnonymous login refused ({second[:40]})"
        return f"{banner}\nAnonymous check inconclusive ({reply[:40]})"
    finally:
        sock.close()


@_register("smtp")
def probe_smtp(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> str:
    """Report the SMTP banner and advertised capabilities (EHLO)."""
    sock = _connect(host, port, timeout)
    sock.settimeout(timeout)
    try:
        banner = _recv_line(sock)
        if not banner.startswith(("220", "2")):
            return banner or "no SMTP banner"
        sock.sendall("EHLO sentinelsx.local\r\n".encode())
        features: list[str] = []
        for _ in range(30):
            line = _recv_line(sock)
            if not line:
                break
            features.append(line)
            if len(line) < 4 or not line[3:4] == "-":
                break
        return "\n".join([banner, *features])
    finally:
        sock.close()


@_register("redis")
def probe_redis(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> str:
    """Send PING and report whether Redis answers (+PONG)."""
    sock = _connect(host, port, timeout)
    sock.settimeout(timeout)
    try:
        sock.sendall(b"PING\r\n")
        reply = sock.recv(64).decode("utf-8", "replace").strip()
        if reply == "+PONG":
            return "Redis PING ok (unauthenticated access)"
        return f"Redis reply: {reply[:60]}"
    finally:
        sock.close()


@_register("mysql")
def probe_mysql(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> str:
    """Parse the MySQL server greeting handshake for its version."""
    sock = _connect(host, port, timeout)
    sock.settimeout(timeout)
    try:
        head = sock.recv(256)
    except OSError:
        return "no MySQL greeting"
    finally:
        sock.close()
    if len(head) < 10 or head[4] != 0x0A:
        return "not a MySQL handshake"
    # greeting layout: [3B len][seq][protocol][version C-string]
    version_bytes = head[5 : head.find(b"\x00", 5)]
    version = version_bytes.decode("ascii", "replace")
    auth_plugin_index = head.find(b"mysql_native_password")
    plugin = "mysql_native_password" if auth_plugin_index != -1 else "unknown"
    return f"MySQL server version {version} (auth plugin: {plugin})"


@_register("vnc")
def probe_vnc(host: str, port: int, timeout: float = DEFAULT_TIMEOUT) -> str:
    """Read the VNC RFB protocol version banner."""
    sock = _connect(host, port, timeout)
    sock.settimeout(timeout)
    try:
        banner = sock.recv(64).decode("ascii", "replace").strip()
    except OSError:
        banner = "no VNC banner"
    finally:
        sock.close()
    return banner if banner.startswith("RFB") else banner or "no VNC banner"


# -- runner ---------------------------------------------------------------------


def run_probes(
    host: str,
    open_ports: list[dict],
    selected: str = "default",
    timeout: float = DEFAULT_TIMEOUT,
    start_delay: float = 0.0,
) -> list[dict]:
    """Run the selected probes against *open_ports* scan entries.

    Args:
        host: Target host (already validated by the caller).
        open_ports: Scan result port dicts (``{"port", "service", ...}``).
        selected: Category name or comma-separated probe ids
            (e.g. ``"http,redis"``).
        timeout: Per-probe timeout in seconds.
        start_delay: Optional politeness delay between probes.

    Returns:
        A list of ``script`` dicts (``{"port", "id", "output"}``).
    """
    probes = _resolve_probes(selected)
    scripts: list[dict] = []
    for entry in open_ports:
        port = int(entry["port"])
        service = (entry.get("service") or "").lower()
        pid = _SERVICE_PROBES.get(service) or _PORT_PROBES.get(port)
        if pid is None or pid not in probes:
            continue
        if start_delay:
            time.sleep(start_delay)
        implementation = _IMPLEMENTATIONS[pid]
        try:
            output = implementation(host, port, timeout)
            confidence = "confirmed" if not output.startswith("no ") else "possible"
        except (OSError, socket.timeout, ssl.SSLError, TimeoutError) as exc:
            output = f"probe failed: {exc}"
            confidence = "possible"
        scripts.append(
            {"port": port, "id": pid, "output": output, "confidence": confidence}
        )
    log_event(
        "operator",
        "scan.probes",
        f"target={host} probes={len(scripts)}",
    )
    return scripts


def _resolve_probes(selected: str) -> set[str]:
    """Resolve a category or comma-separated probe list to probe ids."""
    selected = (selected or "default").strip().lower()
    if selected in CATEGORIES:
        return set(_IMPLEMENTATIONS)
    names = [part.strip() for part in selected.split(",") if part.strip()]
    unknown = [name for name in names if name not in _IMPLEMENTATIONS]
    if unknown:
        raise ValueError(
            f"unknown probe(s) {unknown}; available: {sorted(_IMPLEMENTATIONS)}"
        )
    return set(names)


def available_probes() -> list[str]:
    """Return all registered probe ids (for `--help` and the registry)."""
    return sorted(_IMPLEMENTATIONS)


__all__ = ["CATEGORIES", "DEFAULT_TIMEOUT", "available_probes", "run_probes"]
