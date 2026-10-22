"""``sentinelsx notify`` - push high-signal findings to a webhook.

This is the opt-in alerting path for cron/CI: it selects findings at or above a
severity threshold, skips triaged-away states unless a status is requested, and
POSTs a compact JSON envelope.  Dry runs print the exact payload without any
network traffic.
"""

from __future__ import annotations

import os

from .._console import console, error, success


def add_parser(subparsers) -> None:
    """Register the ``notify`` subcommand."""
    from ...core.findings import SEVERITIES, STATUSES

    parser = subparsers.add_parser(
        "notify",
        help="send high-severity findings to a webhook",
        description=(
            "POST a JSON envelope of findings at or above --min-severity to an "
            "http(s) webhook. Triaged-away findings are skipped unless "
            "--status selects a state explicitly. Evidence and raw module "
            "payloads are never included."
        ),
    )
    parser.add_argument(
        "--webhook",
        metavar="URL",
        help="http(s) endpoint (default: notifications.webhook_url)",
    )
    parser.add_argument(
        "--min-severity",
        choices=SEVERITIES,
        help="minimum severity to include (default: notifications.min_severity or high)",
    )
    parser.add_argument(
        "--status",
        choices=STATUSES,
        help="only findings in this workflow state (default: not dismissed)",
    )
    parser.add_argument("--module", help="only findings from this module")
    parser.add_argument("--target", help="only findings whose target starts with")
    parser.add_argument(
        "--limit", type=int, default=100, metavar="N", help="max findings (default 100)"
    )
    parser.add_argument(
        "--timeout",
        type=float,
        help="request timeout in seconds (default: notifications.timeout or 5)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="print the payload and do not call the webhook",
    )
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    parser.set_defaults(func=run)


def run(args) -> int:
    """Execute the notify command. Returns exit code."""
    from ...core.config import Config
    from ...core.findings import SEVERITIES
    from ...core.notify import (
        NotificationError,
        build_payload,
        select_findings,
        send_webhook,
        validate_webhook,
        webhook_label,
    )
    from .._console import print_json, warn

    cfg = Config()
    url = (
        getattr(args, "webhook", None)
        or cfg.get("notifications.webhook_url", "")
        or ""
    ).strip()
    if not url:
        error(
            "no webhook configured: pass --webhook URL or set "
            "notifications.webhook_url"
        )
        return 2
    try:
        url = validate_webhook(url)
    except ValueError as exc:
        error(str(exc))
        return 2

    min_severity = (
        getattr(args, "min_severity", None)
        or cfg.get("notifications.min_severity", "high")
    )
    if min_severity not in SEVERITIES:
        error(f"invalid notifications.min_severity {min_severity!r}")
        return 2

    limit = int(getattr(args, "limit", 100))
    if limit < 1:
        error("--limit must be at least 1")
        return 2

    timeout = getattr(args, "timeout", None)
    if timeout is None:
        timeout = cfg.get("notifications.timeout", 5)
    try:
        timeout = float(timeout)
    except (TypeError, ValueError):
        error("notifications.timeout must be a number")
        return 2
    if timeout <= 0:
        error("--timeout must be greater than 0")
        return 2

    try:
        findings = select_findings(
            min_severity=min_severity,
            status=getattr(args, "status", None),
            module=getattr(args, "module", None),
            target=getattr(args, "target", None),
            limit=limit,
        )
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(f"could not query findings: {exc}")
        return 1

    payload = build_payload(findings, min_severity=min_severity)
    if getattr(args, "dry_run", False):
        print_json(payload)
        if not args.json:
            warn("dry run: no webhook was called")
        return 0

    label = webhook_label(url)
    if not findings:
        if args.json:
            print_json(
                {
                    "sent": False,
                    "count": 0,
                    "webhook": label,
                    "reason": "no matching findings",
                }
            )
        else:
            console.print(f"nothing to notify ({min_severity}+)")
        return 0

    try:
        status = send_webhook(url, payload, timeout=timeout)
    except NotificationError as exc:
        error(str(exc))
        return 1

    result = {
        "sent": True,
        "count": len(findings),
        "webhook": label,
        "status": status,
        "min_severity": min_severity,
    }
    try:
        from ...core.audit import log_event

        log_event(
            user=_actor(),
            action="findings.notify",
            details=(
                f"count={len(findings)} min_severity={min_severity} "
                f"webhook={label} status={status}"
            ),
        )
    except Exception:  # noqa: BLE001 - auditing must not break delivery
        pass

    if args.json:
        print_json(result)
    else:
        success(f"notified {len(findings)} finding(s) to {label}")
    return 0


def _actor() -> str:
    """Best-effort local actor name for CLI audit events."""
    return os.environ.get("USERNAME") or os.environ.get("USER") or "cli"
