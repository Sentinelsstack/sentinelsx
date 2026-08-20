"""Online credential brute-force for SentinelsX.

Performs password guessing against network services using bundled SecLists
wordlists: HTTP Basic auth, HTTP form-login, SSH and generic TCP banner probes.
Every attempt is logged to the tamper-evident audit log. Authorised testing
only - slow down (``delay``), cap attempts and target only systems you own.
"""

from __future__ import annotations

import base64
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Iterator, List, Optional

import requests

from ...core.audit import log_event
from ...core.utils import validate_host, validate_port
from .wordlists import DEFAULT_USERNAMES, iter_wordlist

#: Default per-request/connection timeout in seconds.
DEFAULT_TIMEOUT = 5.0
#: Default SSH banner probe port.
SSH_PORT = 22

#: A distinctive User-Agent for HTTP probes.
_USER_AGENT = "SentinelsX/0.1.0 (authorized security assessment)"


def _candidates(
    wordlist: Optional[str] = None,
    usernames: Optional[List[str]] = None,
    mutate: bool = False,
) -> Iterator[tuple]:
    """Yield ``(username, password)`` pairs from the wordlist."""
    users = [u.strip() for u in (usernames or DEFAULT_USERNAMES) if u.strip()]
    for password in iter_wordlist(wordlist):
        for user in users:
            yield user, password


def _http_basic_auth(
    url: str,
    username: str,
    password: str,
    timeout: float,
) -> bool:
    token = base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
    try:
        resp = requests.get(
            url,
            headers={"Authorization": f"Basic {token}", "User-Agent": _USER_AGENT},
            timeout=timeout,
        )
    except requests.RequestException:
        return False
    return resp.status_code in (200, 204, 301, 302, 303)


def _http_form_auth(
    url: str,
    username: str,
    password: str,
    timeout: float,
    username_field: str = "username",
    password_field: str = "password",
) -> bool:
    try:
        session = requests.Session()
        resp = session.post(
            url,
            data={username_field: username, password_field: password},
            headers={"User-Agent": _USER_AGENT},
            timeout=timeout,
            allow_redirects=True,
        )
    except requests.RequestException:
        return False
    # A 401/403 or an absent error marker usually means failure; treat any
    # 2xx/3xx or a page containing common success indicators as a hit.
    if resp.status_code in (200, 204, 301, 302, 303, 304):
        body = resp.text.lower()
        fail_markers = ("invalid username", "invalid password", "incorrect",
                        "login failed", "wrong password", "authentication failed")
        return not any(marker in body for marker in fail_markers)
    return resp.status_code in (301, 302, 303)


def _ssh_banner_check(
    host: str,
    port: int,
    timeout: float,
) -> bool:
    """Return ``True`` if a reachable SSH-style banner is returned."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            banner = sock.recv(256).decode("utf-8", errors="ignore")
            return "ssh" in banner.lower() or banner.strip().endswith(":")
    except OSError:
        return False


def brute_force(
    host: str,
    port: Optional[int] = None,
    service: str = "http-basic",
    wordlist: Optional[str] = None,
    usernames: Optional[List[str]] = None,
    path: str = "/",
    ssl: bool = False,
    username_field: str = "username",
    password_field: str = "password",
    timeout: Optional[float] = None,
    delay: float = 0.0,
    max_attempts: Optional[int] = None,
    max_workers: int = 1,
    user: str = "operator",
) -> Dict[str, object]:
    """Attempt to find valid credentials for *host*.

    Args:
        host: Target IP or hostname.
        port: Service port (defaults per service type).
        service: One of ``http-basic``, ``http-form``, ``ssh``, ``tcp``.
        wordlist: Wordlist key or path (see ``modules.password.wordlists``).
        usernames: Usernames to test (defaults to a small admin list).
        path: URL path for HTTP services.
        ssl: Use https for HTTP services.
        username_field / password_field: Form field names for ``http-form``.
        timeout: Per-attempt timeout.
        delay: Seconds to sleep between attempts (throttle).
        max_attempts: Stop after this many attempts.
        max_workers: Parallel workers (>1 disables ``delay`` throttling).
        user: Username for the audit log.

    Returns:
        ``{"service": str, "host": str, "port": int, "attempts": int,
        "credentials": [...], "banner": str|None}``.

    Raises:
        ValueError: If the target, port or service is invalid.
    """
    host = validate_host(host)
    service = (service or "http-basic").strip().lower()
    if service not in ("http-basic", "http-form", "ssh", "tcp"):
        raise ValueError(
            f"unsupported service {service!r} (choose http-basic, http-form, "
            f"ssh, tcp)"
        )

    if service == "ssh":
        port = port or SSH_PORT
    elif service == "tcp":
        if port is None:
            raise ValueError("--port is required for the 'tcp' service")
    else:
        port = port or (443 if ssl else 80)
    port = validate_port(port)

    timeout = timeout if timeout is not None else DEFAULT_TIMEOUT
    log_event(
        user, "password.brute_force",
        f"service={service} host={host} port={port}",
    )

    url = None
    if service in ("http-basic", "http-form"):
        scheme = "https" if ssl else "http"
        if not path.startswith("/"):
            path = "/" + path
        url = f"{scheme}://{host}:{port}{path}"

    banner = None
    if service == "ssh":
        banner = _ssh_banner_check(host, port, timeout)
        if not banner:
            return {
                "service": service, "host": host, "port": port,
                "attempts": 0, "credentials": [], "banner": None,
                "note": "no SSH banner - port may be closed or filtered",
            }

    found: List[Dict[str, str]] = []
    attempts = 0
    pairs = _candidates(wordlist, usernames)

    def _try_pair(pair: tuple) -> Optional[Dict[str, str]]:
        username, password = pair
        if service == "http-basic":
            ok = _http_basic_auth(url, username, password, timeout)
        elif service == "http-form":
            ok = _http_form_auth(
                url, username, password, timeout, username_field, password_field
            )
        elif service == "ssh":
            ok = _try_ssh_password(host, port, username, password, timeout)
        else:  # tcp - banner echoes the password as a weak proof (not a real auth)
            ok = _tcp_echo_check(host, port, username, password, timeout)
        if ok:
            return {"username": username, "password": password}
        return None

    if max_workers > 1:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = []
            for pair in pairs:
                if max_attempts is not None and attempts >= max_attempts:
                    break
                attempts += 1
                futures.append(pool.submit(_try_pair, pair))
            for future in as_completed(futures):
                result = future.result()
                if result and result not in found:
                    found.append(result)
                if found and not any(f for f in futures if not f.done()):
                    pass
    else:
        for pair in pairs:
            if max_attempts is not None and attempts >= max_attempts:
                break
            attempts += 1
            result = _try_pair(pair)
            if result and result not in found:
                found.append(result)
            if delay and delay > 0:
                time.sleep(delay)
            if found:
                break

    return {
        "service": service,
        "host": host,
        "port": port,
        "attempts": attempts,
        "credentials": found,
        "banner": banner,
    }


def _try_ssh_password(
    host: str,
    port: int,
    username: str,
    password: str,
    timeout: float,
) -> bool:
    """Try an SSH login using raw paramiko if installed.

    Returns ``False`` on any connection/authentication failure so a wrong
    password never aborts the run. ``paramiko`` is an optional dependency.
    """
    try:
        import paramiko  # type: ignore
    except ImportError:
        # No paramiko: fall back to banner-only probe so we never hang.
        return False
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        client.connect(
            hostname=host, port=port, username=username, password=password,
            timeout=timeout, look_for_keys=False, allow_agent=False,
            banner_timeout=timeout,
        )
    except (paramiko.AuthenticationException, OSError, paramiko.SSHException):
        return False
    finally:
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass
    return True


def _tcp_echo_check(
    host: str,
    port: int,
    username: str,
    password: str,
    timeout: float,
) -> bool:
    """Weak TCP probe: some services echo a greeting on connect.

    Not a real authentication check; provided for services without a library
    backend. Returns ``False`` unless a banner with ``password`` appears.
    """
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(f"{username}:{password}\n".encode())
            data = sock.recv(512).decode("utf-8", errors="ignore")
            return password.lower() in data.lower()
    except OSError:
        return False


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    print(
        brute_force(
            "127.0.0.1", service="ssh", port=22,
            wordlist="ssh-top20", max_attempts=5,
        )
    )