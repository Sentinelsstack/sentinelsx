"""Breadth-first web crawler for the web-app module.

Walks pages from a starting URL within a single host scope and collects
discovered pages, HTML forms (with their fields) and mailto e-mail
addresses. Everything runs through one shared :class:`requests.Session`
(:data:`SESSION`) so callers and tests can patch transport uniformly.
"""

from __future__ import annotations

import time
from collections import deque
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import requests
from bs4 import BeautifulSoup
from bs4.element import Tag

from ...core.audit import log_event
from . import _scope

#: Shared session for all web-app HTTP activity.
SESSION = requests.Session()

#: Small default delay between requests (politeness / rate limiting).
DEFAULT_DELAY = 0.0

#: Request timeout in seconds.
DEFAULT_TIMEOUT = 10.0


@dataclass
class WebForm:
    """A parsed HTML form."""

    action: str
    method: str
    fields: list[dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable representation."""
        return {"action": self.action, "method": self.method, "fields": self.fields}


@dataclass
class CrawlResult:
    """Aggregated crawl output."""

    target: str
    pages: list[str] = field(default_factory=list)
    forms: list[dict[str, Any]] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """JSON-serialisable representation."""
        return {
            "target": self.target,
            "pages": self.pages,
            "forms": self.forms,
            "emails": self.emails,
            "errors": self.errors,
        }


def _attr(tag: Tag, name: str, default: str = "") -> str:
    """Read an HTML attribute as a plain string (bs4 may return lists)."""
    value = tag.get(name, default)
    return value if isinstance(value, str) else default


def _extract_forms(html: str, page_url: str) -> list[WebForm]:
    """Parse every ``<form>`` on *html* into :class:`WebForm` objects."""
    soup = BeautifulSoup(html, "html.parser")
    forms: list[WebForm] = []
    for tag in soup.find_all("form"):
        action = urljoin(page_url, _attr(tag, "action") or page_url)
        method = (_attr(tag, "method") or "get").lower()
        web_form = WebForm(action=action, method=method)
        for control in tag.find_all(["input", "textarea", "select"]):
            web_form.fields.append(
                {
                    "name": _attr(control, "name"),
                    "type": _attr(control, "type", control.name or ""),
                }
            )
        forms.append(web_form)
    return forms


def _extract_links(html: str, page_url: str) -> list[str]:
    """Return absolute href links found on *html*."""
    soup = BeautifulSoup(html, "html.parser")
    links: list[str] = []
    for anchor in soup.find_all("a", href=True):
        absolute = urljoin(page_url, _attr(anchor, "href"))
        links.append(absolute)
    return links


def _extract_emails(html: str) -> list[str]:
    """Extract ``mailto:`` addresses from *html*."""
    soup = BeautifulSoup(html, "html.parser")
    emails: list[str] = []
    for anchor in soup.find_all("a", href=True):
        href = _attr(anchor, "href")
        if href.lower().startswith("mailto:"):
            emails.append(href.split(":", 1)[1].split("?")[0].strip())
    return emails


def crawl(
    base_url: str,
    max_pages: int = 30,
    allow_subdomains: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
    delay: float = DEFAULT_DELAY,
    auth: tuple[str, str] | None = None,
) -> CrawlResult:
    """Crawl *base_url* breadth-first within the same host scope.

    Args:
        base_url: Starting URL (scheme optional, defaults to http).
        max_pages: Upper bound on pages fetched (safety stop).
        allow_subdomains: Also follow links to subdomains of the base host.
        timeout: Per-request timeout in seconds.
        delay: Seconds to sleep between requests.
        auth: Optional ``(user, password)`` for HTTP Basic authentication.

    Returns:
        A :class:`CrawlResult` with pages, forms, emails and any errors.
    """
    base_url = _scope.validate_url(base_url)
    base_host = _scope.host_of(base_url)
    if auth:
        SESSION.auth = auth

    result = CrawlResult(target=base_url)
    seen: set[str] = set()
    queue: deque[str] = deque([base_url])

    while queue and len(result.pages) < max_pages:
        url = queue.popleft()
        if url in seen:
            continue
        seen.add(url)
        try:
            response = SESSION.get(url, timeout=timeout, allow_redirects=True)
        except requests.RequestException as exc:
            result.errors.append(f"{url}: {exc}")
            continue

        ctype = response.headers.get("Content-Type", "")
        if "text/html" not in ctype and "application/xhtml" not in ctype:
            continue

        result.pages.append(url)
        html = response.text
        result.forms.extend(f.to_dict() for f in _extract_forms(html, url))
        result.emails.extend(_extract_emails(html))

        if delay:
            time.sleep(delay)

        for link in _extract_links(html, url):
            if len(result.pages) + len(queue) >= max_pages:
                break
            if link in seen or not _scope.in_scope(link, base_host, allow_subdomains):
                continue
            queue.append(link)

    result.emails = sorted(set(result.emails))
    log_event("operator", "web.crawl", f"target={base_url} pages={len(result.pages)}")
    return result


def page_info(url: str, timeout: float = DEFAULT_TIMEOUT) -> dict[str, Any]:
    """Fetch a single URL and return title/headers/status metadata."""
    url = _scope.validate_url(url)
    response = SESSION.get(url, timeout=timeout, allow_redirects=True)
    soup = BeautifulSoup(response.text, "html.parser")
    title_tag = soup.find("title")
    return {
        "url": response.url,
        "status": response.status_code,
        "title": title_tag.get_text(strip=True) if title_tag else "",
        "headers": dict(response.headers),
    }


__all__ = ["CrawlResult", "WebForm", "SESSION", "crawl", "page_info"]
