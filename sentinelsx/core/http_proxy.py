"""Global outbound HTTP/SOCKS proxy configuration (Phase 4).

Module-level configure-once state: CLI commands call :func:`set_proxy` at
startup, and every HTTP-capable module picks it up:

* the web-app modules share one :class:`requests.Session`
  (:data:`sentinelsx.modules.web.crawler.SESSION`) whose ``proxies`` are
  applied in place;
* modules that call ``requests.get/--post`` directly (recon technology
  detection, subdomain lookups, password breach checks, exploit search) pass
  :func:`proxies` down per request.

Supported schemes: ``http``, ``https``, ``socks5`` (``socks5h`` resolves
hostnames through the proxy), ``socks4``. SOCKS support requires the
``PySocks`` package.
"""

from __future__ import annotations

from urllib.parse import urlsplit

#: Supported proxy URL schemes.
ALLOWED_SCHEMES = ("http", "https", "socks4", "socks5", "socks5h")

#: Active proxy URL (module-level state; ``None`` = direct connections).
_PROXY: str | None = None


def set_proxy(url: str | None) -> None:
    """Configure (or, with ``None``, disable) the outbound proxy.

    Raises:
        ValueError: If the URL is malformed or uses an unsupported scheme
            (SOCKS without :mod:`socks` installed is also rejected with a
            hint).
    """
    global _PROXY
    if url is None:
        _PROXY = None
        return
    url = str(url).strip()
    if not url:
        _PROXY = None
        return

    parts = urlsplit(url)
    if not parts.scheme or not parts.hostname:
        raise ValueError(
            f"proxy URL {url!r} must include scheme and host, "
            "e.g. http://proxy:8080 or socks5://user:pass@proxy:1080"
        )
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise ValueError(
            f"unsupported proxy scheme {parts.scheme!r} "
            f"(choose from {', '.join(ALLOWED_SCHEMES)})"
        )
    if parts.scheme.lower().startswith("socks"):
        try:
            import socks  # type: ignore[import-untyped]  # noqa: F401
        except ImportError as exc:
            raise ValueError(
                "SOCKS proxy support needs the 'PySocks' package "
                "(python -m pip install pysocks)"
            ) from exc

    # Rebuilt from components so the stored scheme is lowercase.
    url = f"{parts.scheme.lower()}://{parts.netloc}{parts.path or ''}"
    if parts.query:
        url += f"?{parts.query}"
    _PROXY = url


def get_proxy() -> str | None:
    """Return the configured proxy URL (``None`` = direct)."""
    return _PROXY


def proxies() -> dict[str, str] | None:
    """The ``proxies`` mapping for ``requests`` calls, or ``None`` when unset."""
    if _PROXY is None:
        return None
    return {"http": _PROXY, "https": _PROXY}


def apply_to(session) -> None:
    """Apply the current proxy to a :class:`requests.Session` in place.

    Clearing (empty) proxies when unset keeps a re-used session honest after
    :func:`set_proxy(None)`.
    """
    mapping = proxies()
    session.proxies.clear()
    if mapping:
        session.proxies.update(mapping)


__all__ = ["ALLOWED_SCHEMES", "set_proxy", "get_proxy", "proxies", "apply_to"]
