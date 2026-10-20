"""Directory and file enumeration (dirbuster-style) for the web-app module.

Requests candidate paths concurrently from the bundled common-path
wordlist and classifies hits by status code, using a random-baseline
request to filter soft-404 responses.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

import requests

from ...core.audit import log_event
from ...core.utils import resource_path
from . import _scope
from .crawler import DEFAULT_TIMEOUT, SESSION

#: Bundled fallback wordlist.
DEFAULT_WORDLIST = resource_path("data", "wordlists", "common-web-paths.txt")

#: Default concurrency for the enumeration pool.
CONCURRENCY = 10
#: Length tolerance when comparing against the soft-404 baseline.
SOFT404_TOLERANCE = 0.9


def _load_paths(wordlist_path: str | Path | None) -> list[str]:
    """Read non-blank, non-comment paths from a wordlist file."""
    path = Path(wordlist_path) if wordlist_path else DEFAULT_WORDLIST
    if not path.is_file():
        raise FileNotFoundError(f"wordlist not found: {path}")
    entries = [
        line.strip()
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    if not entries:
        raise ValueError(f"wordlist is empty: {path}")
    return entries


def dir_enum(
    base_url: str,
    wordlist_path: str | Path | None = None,
    extensions: list[str] | None = None,
    concurrency: int = CONCURRENCY,
    timeout: float = DEFAULT_TIMEOUT,
) -> dict[str, Any]:
    """Enumerate directories/files under *base_url*.

    Args:
        base_url: Base URL of the target application.
        wordlist_path: Custom wordlist file; defaults to the bundled one.
        extensions: Optional suffixes appended to each entry (e.g.
            ``[".php", ".bak"]``).
        concurrency: Number of parallel requests.
        timeout: Per-request timeout in seconds.

    Returns:
        ``{"target", "found": [...], "forbidden": [...], "soft404": n,
        "checked": n, "errors": [...]}`` where each hit is
        ``{"path", "status", "length"}``.
    """
    base_url = _scope.validate_url(base_url).rstrip("/")
    paths = _load_paths(wordlist_path)
    if extensions:
        expanded: list[str] = []
        for entry in paths:
            expanded.append(entry)
            for ext in extensions:
                ext_clean = ext if ext.startswith(".") else "." + ext
                expanded.append(entry + ext_clean)
        paths = expanded

    # Random baseline to recognise soft-404 pages.
    baseline_url = f"{base_url}/sx-baseline-{len(paths)}-not-real"
    baseline_status, baseline_len = 404, 0
    try:
        baseline = SESSION.get(baseline_url, timeout=timeout, allow_redirects=False)
        baseline_status, baseline_len = baseline.status_code, len(baseline.text)
    except requests.RequestException as exc:
        return {
            "target": base_url,
            "found": [],
            "forbidden": [],
            "soft404": 0,
            "checked": 0,
            "errors": [f"baseline request failed: {exc}"],
        }

    found: list[dict[str, Any]] = []
    forbidden: list[dict[str, Any]] = []
    errors: list[str] = []
    soft404 = 0

    def _check(entry: str) -> tuple[str, requests.Response | None, str | None]:
        url = f"{base_url}/{entry}"
        try:
            return entry, SESSION.get(url, timeout=timeout, allow_redirects=False), None
        except requests.RequestException as exc:
            return entry, None, str(exc)

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = [pool.submit(_check, entry) for entry in paths]
        for future in as_completed(futures):
            entry, response, err = future.result()
            if err is not None or response is None:
                errors.append(f"{entry}: {err}")
                continue
            if response.status_code == baseline_status and (
                abs(len(response.text) - baseline_len)
                <= max(64, SOFT404_TOLERANCE * baseline_len)
            ):
                soft404 += 1
                continue
            if 200 <= response.status_code < 300:
                found.append(
                    {
                        "path": entry,
                        "status": response.status_code,
                        "length": len(response.text),
                    }
                )
            elif response.status_code in (401, 403):
                forbidden.append(
                    {
                        "path": entry,
                        "status": response.status_code,
                        "length": len(response.text),
                    }
                )

    log_event(
        "operator",
        "web.dir_enum",
        f"target={base_url} checked={len(paths)} found={len(found)} forbidden={len(forbidden)}",
    )
    return {
        "target": base_url,
        "found": sorted(found, key=lambda f: f["path"]),
        "forbidden": sorted(forbidden, key=lambda f: f["path"]),
        "soft404": soft404,
        "checked": len(paths),
        "errors": errors,
    }


__all__ = ["DEFAULT_WORDLIST", "dir_enum"]
