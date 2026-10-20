"""Web application penetration-testing module.

Provides crawling, vulnerability probing (XSS/SQLi/NoSQL/LFI/open-redirect/
security headers), directory enumeration and WAF fingerprinting behind
the :class:`WebApp` facade.

Note: the ``dir_enum`` *submodule* is intentionally not rebound as a
function here - ``from .dir_enum import dir_enum`` would shadow the module
attribute and make ``import sentinelsx.modules.web.dir_enum`` ambiguous.
Import the function directly::

    from sentinelsx.modules.web.dir_enum import dir_enum
"""

from __future__ import annotations

from . import _scope, crawler, dir_enum, nosql_scan, vuln_scan  # noqa: F401 - submodule exports
from ._facade import WebApp
from .crawler import SESSION, CrawlResult, WebForm, crawl, page_info
from .vuln_scan import detect_waf, scan_form, scan_url

__all__ = [
    "SESSION",
    "CrawlResult",
    "WebApp",
    "WebForm",
    "crawl",
    "detect_waf",
    "nosql_scan",
    "page_info",
    "scan_form",
    "scan_url",
]
