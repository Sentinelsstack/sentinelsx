"""General-purpose helpers used across SentinelsX.

Contains input validation (IP / domain / port parsing), shell-injection
sanitisation, secure file deletion and small shared utilities.

Everything here is dependency-free so the module stays importable and testable
in isolation.
"""

from __future__ import annotations

import ipaddress
import os
import re
import subprocess
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

#: A conservative hostname pattern (RFC 1123 labels).
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)

#: Characters that should never appear in a value passed to a shell.
_SHELL_UNSAFE = re.compile(r"[;&|`$()<>\"'\\\s\r\n]")

#: Valid roles, kept in sync with :mod:`sentinelsx.core.auth`.
VALID_ROLES = ("admin", "operator", "viewer")


def is_frozen() -> bool:
    """Return ``True`` when running inside a PyInstaller bundle."""
    return bool(getattr(sys, "frozen", False))


def resource_path(*parts: str) -> Path:
    """Resolve a bundled data path.

    In a PyInstaller one-file build, bundled data is unpacked to a temp
    directory exposed via ``sys._MEIPASS``; in a normal run it lives under the
    project root. All static assets (config, data) must resolve through this
    helper so the standalone executable works.
    """
    if is_frozen():
        base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    else:
        base = Path(__file__).resolve().parent.parent
    return base.joinpath(*parts)


#: Environment variable that relocates the writable runtime directory
#: (database, vault, signing keys, logs, reports).  The test-suite points it
#: at a temporary directory so the developer's runtime state is never touched.
RUNTIME_DIR_ENV = "SENTINELSX_DATA_DIR"


def data_path(*parts: str) -> Path:
    """Resolve a writable runtime path (database, vault, logs, reports).

    When frozen, runtime state is stored next to the executable so it persists
    between runs (the ``sys._MEIPASS`` extraction dir is temporary). In a
    normal run it lives under the project root, matching ``PROJECT_ROOT``.
    The ``SENTINELSX_DATA_DIR`` environment variable overrides the base
    directory (used by the test-suite to isolate runtime state).
    """
    override = os.environ.get(RUNTIME_DIR_ENV, "").strip()
    if override:
        base = Path(override).expanduser()
    elif is_frozen():
        base = Path(sys.executable).resolve().parent
    else:
        base = Path(__file__).resolve().parent.parent
    path = base.joinpath(*parts)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def restrict_permissions(path: Path) -> None:
    """Restrict *path* to its owner (key material must not be world-readable).

    * POSIX: ``chmod 0600``.
    * Windows: replace the inherited DACL with a single explicit grant for the
      current account (``icacls /inheritance:r /grant:r <account>:F``).  The
      default inherited ACLs on a profile directory let any process running as
      another local user read ``config/jwt.key``, ``config/audit_hmac.key`` and
      ``config/vault.enc`` - which would allow forging JWTs and the audit chain.

    Failures are swallowed: an unsupported filesystem must not stop the CLI,
    but the key still gets the best protection the platform can offer.
    """
    if sys.platform == "win32":
        _restrict_permissions_windows(path)
        return
    try:
        os.chmod(path, 0o600)
    except (OSError, NotImplementedError):  # pragma: no cover - platform specific
        pass


def _restrict_permissions_windows(path: Path) -> None:
    """Apply an owner-only DACL with ``icacls`` (best effort).

    ``/inheritance:r`` removes every inherited ACE and ``/grant:r`` replaces
    the explicit grants with full control for the current account only.  If the
    ``DOMAIN\\user`` form does not resolve (workgroup machines, renamed
    accounts) the bare ``user`` form is retried.
    """
    account = os.environ.get("USERNAME", "").strip()
    if not account:
        return
    domain = os.environ.get("USERDOMAIN", "").strip()
    principals = [f"{domain}\\{account}", account] if domain else [account]
    for principal in principals:
        try:
            result = subprocess.run(
                [
                    "icacls",
                    str(path),
                    "/inheritance:r",
                    "/grant:r",
                    f"{principal}:F",
                ],
                capture_output=True,
                check=False,
                timeout=15,
            )
        except (OSError, subprocess.SubprocessError):  # pragma: no cover - Windows
            return
        if result.returncode == 0:
            return


def is_ip(value: str) -> bool:
    """Return ``True`` if *value* is a valid IPv4/IPv6 address string."""
    try:
        ipaddress.ip_address(value.strip())
        return True
    except (ValueError, TypeError):
        return False


def validate_ip(value: str) -> str:
    """Validate *value* as an IP address and return it normalised.

    Raises:
        ValueError: If *value* is not a valid IP address.
    """
    addr = ipaddress.ip_address(value.strip())
    return str(addr)


def validate_domain(value: str) -> str:
    """Validate *value* as a hostname and return it lower-cased.

    Accepts single labels such as ``localhost`` and punycode is left untouched.

    Raises:
        ValueError: If *value* is not a syntactically valid domain name.
    """
    host = value.strip().rstrip(".")
    if not host or len(host) > 253:
        raise ValueError(f"invalid domain name: {value!r}")
    if not _DOMAIN_RE.match(host):
        raise ValueError(f"invalid domain name: {value!r}")
    return host.lower()


def validate_host(value: str) -> str:
    """Validate *value* as an IP address *or* a domain name.

    Used wherever a target can be given either way, and guards against SSRF /
    command injection by rejecting everything else.

    Raises:
        ValueError: If the value is neither a valid IP nor a valid domain.
    """
    host = value.strip()
    if is_ip(host):
        return validate_ip(host)
    return validate_domain(host)


@dataclass(frozen=True)
class TargetSpec:
    """A parsed scan target (see :func:`parse_target`)."""

    host: str
    scheme: str | None = None
    port: int | None = None
    from_url: bool = False


def parse_target(value: str) -> TargetSpec:
    """Parse a scan target given as IP, hostname, CIDR or full URL.

    Accepts the shapes people actually type:

    * ``10.0.0.5``, ``example.com``, ``10.0.0.0/24`` - returned unchanged;
    * ``https://example.com/app`` - URL stripped to the bare host;
    * ``http://example.com:8080`` - URL plus the explicit port carried
      separately so callers can merge it into the port spec;
    * ``example.com/`` - stray trailing path tolerated.

    Raises:
        ValueError: If the target is empty or the host part is invalid.
    """
    raw = str(value).strip()
    if not raw:
        raise ValueError("empty target")
    if "://" in raw:
        parts = urlsplit(raw)
        if not parts.hostname:
            raise ValueError(f"invalid URL target: {value!r}")
        try:
            port: int | None = parts.port
        except ValueError as exc:
            raise ValueError(f"invalid port in URL target {value!r}: {exc}") from exc
        return TargetSpec(
            host=parts.hostname,
            scheme=parts.scheme.lower() or None,
            port=port,
            from_url=True,
        )
    try:
        return TargetSpec(host=validate_host(raw))
    except ValueError:
        if "/" in raw:
            # CIDR networks and stray paths both contain '/': CIDR wins.
            from ipaddress import ip_network

            try:
                ip_network(raw, strict=False)
            except ValueError:
                host = raw.split("/", 1)[0]
                return TargetSpec(host=validate_host(host))
            return TargetSpec(host=raw)
        raise


def normalize_target(value: str) -> str:
    """Return the bare host (IP / domain / CIDR) for any accepted target form.

    Docs shorthand for ``parse_target(value).host`` - the port/scheme details
    are only interesting to callers that want to merge URL ports.
    """
    return parse_target(value).host


def validate_port(port: int) -> int:
    """Validate a TCP/UDP port number (1-65535).

    Raises:
        ValueError: If *port* is outside the valid range.
    """
    port = int(port)
    if not 1 <= port <= 65535:
        raise ValueError(f"port out of range (1-65535): {port}")
    return port


def parse_port_spec(spec: str | int | Iterable[int]) -> set[int]:
    """Parse a port specification into a set of port numbers.

    Accepted forms:
        * ``"80"``               - a single port
        * ``"1-1024"``           - an inclusive range
        * ``"22,80,443"``        - a comma-separated list
        * ``"22,80,1-1000"``     - mixed list and ranges
        * an iterable of ints

    Raises:
        ValueError: If the specification is malformed or a port is out of range.
    """
    if isinstance(spec, (int, str)):
        parts: Iterable[str] = [str(spec)] if isinstance(spec, int) else spec.split(",")
    else:
        parts = [str(p) for p in spec]

    ports: set[int] = set()
    for raw in parts:
        raw = raw.strip()
        if not raw:
            continue
        if "-" in raw:
            lo_s, _, hi_s = raw.partition("-")
            lo, hi = int(lo_s), int(hi_s)
            if lo < 1 or hi > 65535 or lo > hi:
                raise ValueError(f"invalid port range: {raw!r}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(validate_port(int(raw)))
    if not ports:
        raise ValueError("empty port specification")
    return ports


def sanitize_shell_arg(value: str) -> str:
    """Return *value* unchanged only if it is safe to embed as a shell argument.

    Rejects values containing shell metacharacters or whitespace, preventing
    command-injection through user-controlled input.

    Raises:
        ValueError: If *value* contains unsafe characters.
    """
    if value is None:
        raise ValueError("value must not be None")
    value = str(value)
    if not value:
        raise ValueError("value must not be empty")
    if _SHELL_UNSAFE.search(value):
        raise ValueError(f"value contains shell-unsafe characters: {value!r}")
    return value


def secure_delete(path: str | Path, passes: int = 3) -> None:
    """Securely overwrite and delete *path*.

    The file is overwritten *passes* times with random data (default 3) before
    being removed. Note that on journaled filesystems or SSDs this reduces but
    does not guarantee unrecoverability.

    Raises:
        OSError: If the file cannot be opened or removed.
    """
    p = Path(path)
    if not p.is_file():
        return
    length = p.stat().st_size
    with open(p, "rb+") as fh:
        for _ in range(passes):
            fh.seek(0)
            fh.write(os.urandom(length))
            fh.flush()
            os.fsync(fh.fileno())
    p.unlink()


def now_utc_iso() -> str:
    """Return the current UTC time as an ISO-8601 string."""
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).isoformat()


def get_client_ip() -> str:
    """Return the "client" IP for audit logging.

    SentinelsX is a local CLI tool, so this returns the loopback address. A future
    web UI can override this with the real remote address.
    """
    return "127.0.0.1"
