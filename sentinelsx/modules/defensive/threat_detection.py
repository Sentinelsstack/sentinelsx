"""Threat detection for the SentinelsX defensive module.

Implements:

* :func:`detect_web_attacks` - flags common web attack patterns (SQLi, XSS,
  command injection, path traversal) in arbitrary input data.
* :func:`analyze_log` - reviews a collection of log entries (audit-log dicts
  or plain lines) for intrusion indicators such as repeated failed logins and
  suspicious user agents.

All detection is rule-based and returns human-readable reasons, so callers can
render alerts without parsing regexes themselves.
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from typing import Any

from ...core.config import Config

#: Severity strings sorted low -> high (kept in sync with settings.yaml).
SEVERITIES = ("info", "low", "medium", "high", "critical")

#: (regex, attack type, severity).
_WEB_PATTERNS = [
    # SQL injection
    (re.compile(r"('|\")\s*(or|and)\s+1\s*=\s*1\b", re.IGNORECASE), "SQLi", "high"),
    (re.compile(r"union\s+(all\s+)?select\b", re.IGNORECASE), "SQLi", "high"),
    (re.compile(r"information_schema", re.IGNORECASE), "SQLi", "medium"),
    (re.compile(r"sleep\s*\(\s*\d+\s*\)", re.IGNORECASE), "SQLi (time-based)", "high"),
    (re.compile(r"or\s+1=1\s*--", re.IGNORECASE), "SQLi (comment)", "high"),
    (re.compile(r"0x[0-9a-fA-F]{4,}"), "SQLi (hex bypass)", "medium"),
    (re.compile(r"waitfor\s+delay\b", re.IGNORECASE), "SQLi (MSSQL delay)", "high"),
    # NoSQL injection (MongoDB-style operators)
    (
        re.compile(
            r"(?:%24|\$)(ne|gt|lt|gte|lte|regex|exists|where)\b",
            re.IGNORECASE,
        ),
        "NoSQL Injection (operator)",
        "high",
    ),
    (
        re.compile(r"\$where\b", re.IGNORECASE),
        "NoSQL Injection ($where)",
        "high",
    ),
    (
        re.compile(r"[\"']\$(ne|gt|lt|regex|exists|where)[\"']", re.IGNORECASE),
        "NoSQL Injection (operator in JSON body)",
        "high",
    ),
    # XSS
    (re.compile(r"<script[^>]*>", re.IGNORECASE), "XSS", "high"),
    (re.compile(r"<svg[^>]*onload[^>]*>", re.IGNORECASE), "XSS", "high"),
    (re.compile(r"<img[^>]*onerror\s*=", re.IGNORECASE), "XSS", "high"),
    (re.compile(r"javascript\s*:", re.IGNORECASE), "XSS (javascript URI)", "medium"),
    (
        re.compile(r"on(error|load|click)\s*=", re.IGNORECASE),
        "XSS (event handler)",
        "medium",
    ),
    # command injection
    (
        re.compile(
            r"[;&|`]\s*(ls|id|cat|whoami|wget|curl|bash|sh|nc|nslookup)\b",
            re.IGNORECASE,
        ),
        "Command Injection",
        "critical",
    ),
    (re.compile(r"\$\([^)]*\)"), "Command Injection (subshell)", "critical"),
    (re.compile(r"`[^`]*`"), "Command Injection (backticks)", "critical"),
    # path traversal
    (re.compile(r"(\.\./){2,}"), "Path Traversal", "medium"),
    (re.compile(r"%2e%2e%2f", re.IGNORECASE), "Path Traversal (encoded)", "medium"),
    (
        re.compile(r"\b(etc/passwd|boot\.ini|\.\./\.\./)\b", re.IGNORECASE),
        "Path Traversal",
        "medium",
    ),
]

#: (regex, reason) for suspicious User-Agent values in logs.
_SUSPICIOUS_UAS = [
    (re.compile(r"sqlmap", re.IGNORECASE), "SQLMap scanner"),
    (re.compile(r"nikto", re.IGNORECASE), "Nikto scanner"),
    (re.compile(r"nmap", re.IGNORECASE), "Nmap scan traffic"),
    (re.compile(r"dirb|gobuster|ffuf|wfuzz", re.IGNORECASE), "web fuzzer"),
    (re.compile(r"metasploit", re.IGNORECASE), "Metasploit framework"),
    (re.compile(r"nessus|openvas|acunetix", re.IGNORECASE), "vulnerability scanner"),
    (re.compile(r"masscan", re.IGNORECASE), "Masscan scanner"),
    (re.compile(r"hydra|medusa|john the ripper", re.IGNORECASE), "password cracker"),
]


def detect_web_attacks(data: str | bytes) -> list[dict[str, Any]]:
    """Scan *data* for common web-attack patterns.

    Args:
        data: Input to inspect (a query string, log line, payload, ...).

    Returns:
        A list of ``{"attack", "severity", "matched"}`` records.
    """
    text = data.decode("utf-8", "ignore") if isinstance(data, bytes) else str(data)
    hits: list[dict[str, Any]] = []
    for pattern, attack, severity in _WEB_PATTERNS:
        m = pattern.search(text)
        if m:
            hits.append({"attack": attack, "severity": severity, "matched": m.group(0)})
    return hits


def detect_sqli(data: str | bytes) -> bool:
    """``True`` if *data* looks like an SQL-injection attempt."""
    return any(h["attack"].startswith("SQLi") for h in detect_web_attacks(data))


def detect_xss(data: str | bytes) -> bool:
    """``True`` if *data* looks like an XSS attempt."""
    return any(h["attack"].startswith("XSS") for h in detect_web_attacks(data))


def analyze_log(entries: Sequence[dict | str]) -> dict[str, Any]:
    """Review log entries for intrusion indicators.

    Args:
        entries: Audit-log dicts (with ``action``/``details``/``user``) or
            plain text lines.

    Returns:
        ``{"alerts": [...], "failed_logins": int, "suspicious_ua": [...]}``.
        Alerts use severities from :data:`SEVERITIES`.
    """
    threshold = int(Config().get("defensive.max_failed_logins_before_alert", 5))
    alerts: list[dict[str, Any]] = []
    failed_logins = 0
    suspicious_ua: list[str] = []
    login_alerted = False

    for entry in entries:
        if isinstance(entry, dict):
            action = (entry.get("action") or "").lower()
            text = " ".join(str(v) for k, v in entry.items() if k != "hmac")
            user = entry.get("user", "?")
        else:
            action = ""
            text = str(entry)
            user = "?"

        if "fail" in action and "login" in action:
            failed_logins += 1
            if failed_logins >= threshold and not login_alerted:
                login_alerted = True
                alerts.append(
                    {
                        "level": "high",
                        "reason": f"more than {threshold} failed logins observed",
                        "user": user,
                    }
                )

        ua = _extract_ua(text)
        if ua:
            for pattern, label in _SUSPICIOUS_UAS:
                if pattern.search(ua):
                    suspicious_ua.append(f"{user}: {ua}")
                    alerts.append(
                        {
                            "level": "medium",
                            "reason": f"suspicious User-Agent ({label})",
                            "user": user,
                        }
                    )
                    break

        for hit in detect_web_attacks(text):
            alerts.append(
                {
                    "level": hit["severity"],
                    "reason": f"{hit['attack']} attempt (matched {hit['matched']!r})",
                    "user": user,
                }
            )

    return {
        "alerts": alerts,
        "failed_logins": failed_logins,
        "suspicious_ua": suspicious_ua,
    }


def _extract_ua(text: str) -> str:
    """Best-effort User-Agent extraction from a log line."""
    m = re.search(r'"User-Agent[^"]*"', text, re.IGNORECASE)
    if m:
        return m.group(0)
    m = re.search(r"User[- ]Agent[:=]\s*([^;\r\n]+)", text, re.IGNORECASE)
    return m.group(1).strip() if m else ""


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    hits = detect_web_attacks("username=' OR 1=1 --")
    print("web attacks:", hits)
    log = [
        {"user": "alice", "action": "auth.login_failed", "details": "wrong password"},
        {"user": "alice", "action": "auth.login_failed", "details": "wrong password"},
        {"user": "alice", "action": "auth.login_failed", "details": "wrong password"},
        {"user": "alice", "action": "auth.login_failed", "details": "wrong password"},
        {"user": "alice", "action": "auth.login_failed", "details": "wrong password"},
        {"user": "bob", "action": "scan.start", "details": "User-Agent: sqlmap/1.7"},
    ]
    print("log analysis:", analyze_log(log))
