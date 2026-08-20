"""Technology fingerprinting for SentinelsX recon.

:func:`detect` fetches a URL once (with a bounded timeout) and inspects the
HTTP headers and HTML content for signatures of known technologies: web
servers, CMSs, JS frameworks, analytics, etc.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional

import requests
from bs4 import BeautifulSoup

#: Default per-request timeout in seconds.
HTTP_TIMEOUT = 10
#: A descriptive User-Agent for the fingerprinting request.
USER_AGENT = "SentinelsX/0.1.0 (technology fingerprinting; local operator)"

#: Signature rules: (regex-pattern, technology name, category, confidence).
_SIGNATURES = [
    (re.compile(r"nginx", re.I), "Nginx", "Web Server", 1.0),
    (re.compile(r"apache", re.I), "Apache", "Web Server", 1.0),
    (re.compile(r"Microsoft-IIS", re.I), "IIS", "Web Server", 1.0),
    (re.compile(r"cloudflare", re.I), "Cloudflare", "CDN/WAF", 1.0),
    (re.compile(r"wordpress", re.I), "WordPress", "CMS", 0.9),
    (re.compile(r"wp-content", re.I), "WordPress", "CMS", 0.8),
    (re.compile(r"drupal", re.I), "Drupal", "CMS", 0.9),
    (re.compile(r"joomla", re.I), "Joomla", "CMS", 0.9),
    (re.compile(r"react(\.|\b)", re.I), "React", "JavaScript Framework", 0.8),
    (re.compile(r"vue(\.|\b)", re.I), "Vue.js", "JavaScript Framework", 0.8),
    (re.compile(r"angular", re.I), "AngularJS", "JavaScript Framework", 0.8),
    (re.compile(r"jquery", re.I), "jQuery", "JavaScript Library", 0.8),
    (re.compile(r"bootstrap", re.I), "Bootstrap", "CSS Framework", 0.7),
    (re.compile(r"google-analytics|gtag", re.I), "Google Analytics", "Analytics", 0.8),
    (re.compile(r"php(\.|/|\d)", re.I), "PHP", "Language", 0.7),
    (re.compile(r"python|django", re.I), "Python (Django)", "Language/Framework", 0.7),
    (re.compile(r"ruby on rails|_rails", re.I), "Ruby on Rails", "Framework", 0.8),
    (re.compile(r"asp\.net|aspx", re.I), "ASP.NET", "Framework", 0.9),
    (re.compile(r"tomcat", re.I), "Apache Tomcat", "Application Server", 1.0),
    (re.compile(r"openssl", re.I), "OpenSSL", "Crypto Library", 0.5),
    (re.compile(r"phpmyadmin", re.I), "phpMyAdmin", "Admin Panel", 0.9),
]


def detect(url: str, timeout: int = HTTP_TIMEOUT) -> Dict:
    """Fingerprint the technologies serving *url*.

    Args:
        url: Full URL (``http(s)://host[/path]``). The host part is validated
            to reject SSRF-style payloads.
        timeout: Per-request timeout in seconds.

    Returns:
        A dict with ``url``, ``status_code``, ``server``, ``headers`` (a
        reduced, serialisable copy) and ``technologies`` (list of
        ``{"name", "category", "confidence"}``).
    """
    url = _validate_url(url)
    headers = {"User-Agent": USER_AGENT}
    result: Dict = {"url": url, "technologies": []}

    try:
        resp = requests.get(url, headers=headers, timeout=timeout, verify=True)
        resp.raise_for_status()
    except requests.RequestException as exc:
        result["error"] = str(exc)
        return result

    result["status_code"] = resp.status_code
    result["server"] = resp.headers.get("Server", "")
    result["headers"] = {
        k: v
        for k, v in resp.headers.items()
        if k.lower()
        in ("server", "x-powered-by", "x-generator", "content-type", "set-cookie")
    }

    html = resp.text[:1_000_000]  # cap content size for analysis
    blob = "\n".join([html, " ".join(f"{k}:{v}" for k, v in resp.headers.items())])
    result["technologies"] = _match(blob, html)
    return result


def _validate_url(url: str) -> str:
    """Validate the URL host to reject SSRF payloads and return the URL."""
    from urllib.parse import urlparse

    from ...core.utils import validate_host

    url = (url or "").strip()
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme: {parsed.scheme!r}")
    if not parsed.hostname:
        raise ValueError(f"invalid URL (no host): {url!r}")
    validate_host(parsed.hostname)
    return url


def _match(blob: str, html: str) -> List[Dict[str, object]]:
    """Run every signature against the combined header+HTML blob."""
    found: List[Dict[str, object]] = []
    seen = set()
    for pattern, name, category, confidence in _SIGNATURES:
        if name in seen:
            continue
        if pattern.search(blob):
            seen.add(name)
            source = "header"
            if pattern.search(html) and not pattern.search(blob.split("\n", 1)[0]):
                source = "html"
            found.append(
                {"name": name, "category": category, "confidence": confidence}
            )
    return found


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    import json

    print(json.dumps(detect("https://example.com"), indent=2))
