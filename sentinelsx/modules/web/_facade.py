"""High-level :class:`WebApp` facade combining all web-app sub-modules.

Mirrors :class:`sentinelsx.modules.recon.Recon`: one coordinated entry
point returning a JSON-serialisable dict shared by the CLI, web GUI,
reporting and automation layers.
"""

from __future__ import annotations

from typing import Any

from . import _scope
from .crawler import crawl
from .dir_enum import dir_enum
from .vuln_scan import detect_waf, scan_form, scan_url


class WebApp:
    """Coordinates crawling, scanning, directory and WAF checks.

    Example::

        wa = WebApp()
        result = wa.run("http://127.0.0.1:8080", crawl=True, scan=True)

    Failed sub-steps are captured under ``"errors"`` instead of aborting
    the whole run.
    """

    def __init__(self, **options: Any) -> None:
        self.options = dict(options)

    def run(self, target: str, **options: Any) -> dict[str, Any]:
        """Run the requested web-app checks against *target*.

        Args:
            target: Starting URL (scheme optional, defaults to http).
            options: Any of ``crawl``, ``scan``, ``dirs``, ``waf``,
                ``max_pages``, ``wordlist``, ``extensions``, ``delay``,
                ``allow_subdomains``, ``auth``. ``scan`` implies a crawl
                (parameters and forms are discovered, then probed).

        Returns:
            A dict with ``target`` and per-action keys plus ``errors``.
        """
        opts = {**self.options, **options}
        target = _scope.validate_url(target)
        max_pages = int(opts.get("max_pages", 30))
        allow_subdomains = bool(opts.get("allow_subdomains"))
        delay = float(opts.get("delay", 0) or 0)
        auth = opts.get("auth") if isinstance(opts.get("auth"), (list, tuple)) else None
        wordlist = opts.get("wordlist")
        extensions = opts.get("extensions")

        result: dict[str, Any] = {"target": target, "errors": []}
        do_crawl = bool(opts.get("crawl"))
        do_scan = bool(opts.get("scan", True))
        do_dirs = bool(opts.get("dirs"))
        do_waf = bool(opts.get("waf"))

        crawl_result: dict[str, Any] | None = None
        if do_crawl or do_scan:
            try:
                crawl_result = crawl(
                    target,
                    max_pages=max_pages,
                    allow_subdomains=allow_subdomains,
                    delay=delay,
                    auth=auth,
                ).to_dict()
                result["crawl"] = crawl_result
            except Exception as exc:  # noqa: BLE001 - report, don't abort
                result["errors"].append(f"crawl: {exc}")
                crawl_result = None

        if do_scan:
            findings: list[dict[str, Any]] = []
            try:
                scan_result = scan_url(target)
                findings.extend(scan_result["findings"])
            except Exception as exc:  # noqa: BLE001
                result["errors"].append(f"scan_url: {exc}")

            if crawl_result is not None:
                for page in crawl_result.get("pages", []):
                    if page == target:
                        continue
                    try:
                        findings.extend(scan_url(page)["findings"])
                    except Exception as exc:  # noqa: BLE001
                        result["errors"].append(f"scan_url({page}): {exc}")
                for form in crawl_result.get("forms", []):
                    try:
                        findings.extend(scan_form(form))
                    except Exception as exc:  # noqa: BLE001
                        result["errors"].append(
                            f"scan_form({form.get('action')}): {exc}"
                        )

            result["findings"] = findings

        if do_dirs:
            try:
                result["directories"] = dir_enum(
                    target, wordlist_path=wordlist, extensions=extensions
                )
            except Exception as exc:  # noqa: BLE001
                result["errors"].append(f"dir_enum: {exc}")

        if do_waf:
            try:
                result["waf"] = detect_waf(target)
            except Exception as exc:  # noqa: BLE001
                result["errors"].append(f"waf: {exc}")

        return result

    # -- convenience shortcuts ----------------------------------------------

    def crawl_site(self, target: str, max_pages: int = 30) -> dict[str, Any]:
        """Return only the crawl result for *target*."""
        return crawl(target, max_pages=max_pages).to_dict()

    def scan_site(self, target: str, max_pages: int = 30) -> list[dict[str, Any]]:
        """Crawl *target* and return all findings."""
        result = self.run(target, scan=True, max_pages=max_pages)
        return list(result.get("findings", []))


__all__ = ["WebApp"]
