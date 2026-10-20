"""URL validation and scope enforcement for the web-app module.

Every URL that enters the module passes through :func:`validate_url` so only
``http``/``https`` targets with a host are ever contacted (no ``file://``, no
scheme-less garbage). :func:`in_scope` keeps the crawler and scanners pinned
to the authorised target host so following a link can never pivot the tool
against an unrelated third party.
"""

from __future__ import annotations

from urllib.parse import urldefrag, urlparse

#: Schemes the module is willing to talk to.
ALLOWED_SCHEMES = ("http", "https")


def validate_url(url: str) -> str:
    """Normalise and validate *url* as an http(s) URL.

    A missing scheme is upgraded to ``http://`` so ``localhost:8080`` style
    targets work. Fragments are stripped.

    Returns:
        The normalised URL string.

    Raises:
        ValueError: If the URL has no host or uses a disallowed scheme.
    """
    url = str(url).strip()
    if not url:
        raise ValueError("URL must not be empty")
    if "://" not in url:
        url = "http://" + url
    parsed = urlparse(url)
    if parsed.scheme not in ALLOWED_SCHEMES:
        raise ValueError(f"disallowed URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError(f"URL has no host: {url!r}")
    clean, _ = urldefrag(url)
    return clean


def host_of(url: str) -> str:
    """Return the lower-cased hostname of *url* (raises via :func:`validate_url`)."""
    return urlparse(validate_url(url)).hostname or ""


def in_scope(url: str, base_host: str, allow_subdomains: bool = False) -> bool:
    """Return ``True`` when *url* may be followed during a crawl.

    Args:
        url: Candidate URL (must be absolute http(s)).
        base_host: The authorised host (lower-case).
        allow_subdomains: Also allow hosts that end with ``.base_host``.
    """
    try:
        host = host_of(url)
    except ValueError:
        return False
    if host == base_host:
        return True
    if allow_subdomains and host.endswith("." + base_host):
        return True
    return False
