"""Opt-in webhook notifications for high-signal findings.

The payload is a deliberately small projection of each finding: identity,
classification, location, remediation and timestamps, but never the raw
evidence or module payloads (which may contain credentials).  The CLI wraps
:func:`send_webhook` with filtering, dry-run and audit behaviour; this module
stays transport-only so it is easy to test and reuse.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Iterable

from .findings import (
    SEVERITIES,
    SEVERITY_RANK,
    TRIAGED_AWAY,
    Finding,
    load_findings,
    normalise_severity,
)

#: Fields that may leave the host.  Evidence/raw are intentionally absent.
PAYLOAD_FIELDS = (
    "id",
    "fingerprint",
    "module",
    "category",
    "title",
    "severity",
    "confidence",
    "status",
    "target",
    "port",
    "cvss",
    "cvss_source",
    "cvss_vector",
    "cwe",
    "tags",
    "references",
    "assignee",
    "remediation",
    "occurrence_count",
    "first_seen_at",
    "last_seen_at",
    "discovered_at",
)


class NotificationError(RuntimeError):
    """Raised when a webhook cannot be delivered."""


def select_findings(
    min_severity: str = "high",
    status: str | None = None,
    module: str | None = None,
    target: str | None = None,
    limit: int = 100,
) -> list[Finding]:
    """Return notifiable findings, worst (then newest) first.

    With no explicit *status*, triaged-away findings
    (``false_positive``/``accepted``/``closed``) are excluded.  An explicit
    status means "only this state" and is applied as-is.
    """
    threshold = SEVERITY_RANK[normalise_severity(min_severity)]
    findings = load_findings(
        module=module,
        target=target,
        status=status,
        limit=None,
    )
    selected = [finding for finding in findings if finding.rank() >= threshold]
    if status is None:
        selected = [
            finding for finding in selected if finding.status not in TRIAGED_AWAY
        ]
    selected.sort(key=lambda finding: (finding.rank(), finding.discovered_at))
    selected.reverse()
    return selected[: max(0, int(limit))]


def build_payload(
    findings: Iterable[Finding],
    min_severity: str = "high",
) -> dict[str, Any]:
    """Build the JSON envelope posted to the webhook."""
    items: list[dict[str, Any]] = []
    for finding in findings:
        record = finding.to_dict()
        items.append({key: record.get(key) for key in PAYLOAD_FIELDS})
    return {
        "event": "sentinelsx.findings",
        "source": "sentinelsx",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "min_severity": normalise_severity(min_severity),
        "count": len(items),
        "findings": items,
    }


def validate_webhook(url: str) -> str:
    """Validate an ``http(s)`` webhook URL (raises ``ValueError``)."""
    candidate = (url or "").strip()
    parsed = urllib.parse.urlsplit(candidate)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("webhook must be an http:// or https:// URL")
    return candidate


def webhook_label(url: str) -> str:
    """Short, secret-free label for output and audit (drops query/userinfo)."""
    parsed = urllib.parse.urlsplit(url)
    host = parsed.hostname or ""
    if parsed.port:
        host = f"{host}:{parsed.port}"
    return f"{parsed.scheme}://{host}{parsed.path or '/'}"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse redirects so the payload cannot be forwarded elsewhere."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]
        raise NotificationError(
            f"webhook redirected (HTTP {code}); refusing to follow"
        )


def send_webhook(url: str, payload: dict[str, Any], timeout: float = 5.0) -> int:
    """POST *payload* as JSON; return the HTTP status or raise.

    Raises:
        ValueError: If *url* is not http(s).
        NotificationError: On connection errors, timeouts, redirects or
            non-2xx responses.
    """
    target = validate_webhook(url)
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        target,
        data=data,
        method="POST",
        headers={
            "Content-Type": "application/json; charset=utf-8",
            "User-Agent": "SentinelsX-notify/1",
        },
    )
    opener = urllib.request.build_opener(_NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            response.read(1024)
            status = int(response.status)
    except urllib.error.HTTPError as exc:
        raise NotificationError(f"webhook returned HTTP {exc.code}") from exc
    except urllib.error.URLError as exc:
        raise NotificationError(f"webhook unreachable: {exc.reason}") from exc
    except (TimeoutError, OSError) as exc:
        raise NotificationError(f"webhook failed: {exc}") from exc
    if status < 200 or status >= 300:
        raise NotificationError(f"webhook returned HTTP {status}")
    return status


__all__ = [
    "NotificationError",
    "PAYLOAD_FIELDS",
    "SEVERITIES",
    "build_payload",
    "select_findings",
    "send_webhook",
    "validate_webhook",
    "webhook_label",
]
