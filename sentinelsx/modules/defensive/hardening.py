"""System hardening checks for the SentinelsX defensive module.

Provides CIS-benchmark-inspired checks that can run on the local machine:

* password-policy checks (Windows via ``net accounts``, Linux via
  ``/etc/login.defs``/``/etc/pam.d``)
* open-port review (against a supplied scan result)
* SSH password-authentication detection (``/etc/ssh/sshd_config``)

Every check returns a consistent structure so the reporting layer can render
a hardening dashboard. Detection is best-effort: when a setting cannot be
inspected it is reported as "unknown" rather than failing.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path
from typing import Any

#: Common insecure ports that should not be exposed.
_INSECURE_PORTS = {
    23: "Telnet (cleartext)",
    21: "FTP (cleartext)",
    445: "SMB exposed",
    3389: "RDP exposed",
    5900: "VNC",
    6379: "Redis without auth",
    27017: "MongoDB without auth",
}


def run_checks(scan_result: Any = None) -> dict[str, Any]:
    """Run every hardening check and aggregate the results.

    Args:
        scan_result: Optional scan result (as accepted by the vuln assessment)
            used for the open-ports review.

    Returns:
        ``{"checks": [...], "summary": {"pass", "fail", "warn", "unknown"}}``.
    """
    checks: list[dict[str, Any]] = []
    checks.append(check_password_policy())
    checks.append(check_ssh_password_auth())
    if scan_result is not None:
        checks.append(check_open_ports(scan_result))
    else:
        checks.append(_open_ports_not_run())

    summary = {"pass": 0, "fail": 0, "warn": 0, "unknown": 0}
    for c in checks:
        summary[c["status"]] = summary.get(c["status"], 0) + 1
    return {"checks": checks, "summary": summary}


def check_password_policy() -> dict[str, Any]:
    """Inspect the local password policy (Windows/Linux)."""
    if _is_windows():
        return _check_windows_password_policy()
    return _check_linux_password_policy()


def check_open_ports(scan_result: Any) -> dict[str, Any]:
    """Review open ports for insecure services.

    Args:
        scan_result: Scan result (dict, JSON string or ScanResult).

    Returns:
        A check result flagging any insecure exposed ports.
    """
    from .vuln_assessment import _extract_hosts

    exposed = []
    try:
        hosts = _extract_hosts(scan_result)
    except (TypeError, ValueError):
        return _open_ports_not_run()
    for host in hosts:
        for port in host.get("ports", []):
            if port.get("state") not in ("open", "unfiltered"):
                continue
            number = int(port.get("port", 0))
            if number in _INSECURE_PORTS:
                exposed.append(
                    f"{host.get('address', '?')}:{number} ({_INSECURE_PORTS[number]})"
                )
    if exposed:
        return {
            "check": "insecure open ports",
            "status": "fail",
            "finding": "insecure services exposed: " + ", ".join(exposed),
            "recommendation": "close or firewall these services; use encrypted "
            "alternatives (SSH, SFTP, HTTPS).",
        }
    return {
        "check": "insecure open ports",
        "status": "pass",
        "finding": "no known-insecure services exposed",
        "recommendation": "",
    }


def check_ssh_password_auth(config_path: str | None = None) -> dict[str, Any]:
    """Check whether SSH allows password authentication.

    Looks for ``PasswordAuthentication yes`` in the OpenSSH server config. On
    platforms where the file does not exist the check reports "unknown" with
    guidance.

    Args:
        config_path: Optional explicit path to ``sshd_config``.

    Returns:
        A check result recommending key-based authentication.
    """
    candidates = [
        config_path,
        "/etc/ssh/sshd_config",
        r"C:\ProgramData\ssh\sshd_config",
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            try:
                text = Path(candidate).read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            for line in text.splitlines():
                stripped = re.sub(r"\s+#.*$", "", line).strip()
                m = re.match(r"^\s*PasswordAuthentication\s+(\w+)", stripped)
                if m:
                    enabled = m.group(1).lower() == "yes"
                    return {
                        "check": "SSH password authentication",
                        "status": "fail" if enabled else "pass",
                        "finding": (
                            "PasswordAuthentication is enabled"
                            if enabled
                            else "PasswordAuthentication is disabled"
                        ),
                        "recommendation": (
                            "disable password authentication and require "
                            "ed25519/ECDSA keys"
                            if enabled
                            else ""
                        ),
                    }
            return {
                "check": "SSH password authentication",
                "status": "warn",
                "finding": "sshd_config present but PasswordAuthentication "
                "is not set explicitly",
                "recommendation": "set PasswordAuthentication no explicitly",
            }
    return {
        "check": "SSH password authentication",
        "status": "unknown",
        "finding": "no sshd_config found on this host",
        "recommendation": "install OpenSSH and set PasswordAuthentication no",
    }


# -- platform-specific password policy -------------------------------------


def _is_windows() -> bool:
    import sys

    return sys.platform.startswith("win")


def _check_windows_password_policy() -> dict[str, Any]:
    """Parse ``net accounts`` output on Windows."""
    try:
        out = subprocess.run(
            ["net", "accounts"], capture_output=True, text=True, timeout=15, check=False
        ).stdout
    except (OSError, subprocess.TimeoutExpired):
        return _policy_unknown()

    min_len = _net_accounts_value(out, "Minimum password length")
    failures = []
    if min_len is not None and int(min_len) < 12:
        failures.append("minimum password length below 12 characters")
    if _net_accounts_value(out, "Lockout threshold") in (None, "0"):
        failures.append("account lockout threshold disabled/not enforced")

    return {
        "check": "password policy",
        "status": "fail" if failures else "pass",
        "finding": "; ".join(failures) if failures else "password policy acceptable",
        "recommendation": (
            "require >= 12-char passwords and a lockout threshold after "
            "failed attempts"
            if failures
            else ""
        ),
    }


def _net_accounts_value(text: str, label: str) -> str | None:
    m = re.search(rf"{re.escape(label)}\s*:?\s*([^\r\n]+)", text, re.IGNORECASE)
    return m.group(1).strip() if m else None


def _check_linux_password_policy() -> dict[str, Any]:
    """Inspect common Linux password-policy files (best-effort)."""
    findings = []
    login_defs = Path("/etc/login.defs")
    if login_defs.is_file():
        text = login_defs.read_text(encoding="utf-8", errors="ignore")
        m = re.search(r"^\s*PASS_MIN_LEN\s+(\d+)", text, re.MULTILINE)
        if m and int(m.group(1)) < 12:
            findings.append("PASS_MIN_LEN below 12")
    pam_path = Path("/etc/pam.d/common-password")
    if pam_path.is_file() and "pam_pwquality" not in pam_path.read_text(
        encoding="utf-8", errors="ignore"
    ):
        findings.append("pam_pwquality not enforcing password quality")
    return {
        "check": "password policy",
        "status": "fail" if findings else "pass",
        "finding": "; ".join(findings) if findings else "no obvious policy weaknesses",
        "recommendation": "enforce >= 12-char passwords via pam_pwquality and login.defs",
    }


def _policy_unknown() -> dict[str, Any]:
    return {
        "check": "password policy",
        "status": "unknown",
        "finding": "could not read the local password policy",
        "recommendation": "review the local security policy manually",
    }


def _open_ports_not_run() -> dict[str, Any]:
    return {
        "check": "insecure open ports",
        "status": "unknown",
        "finding": "no scan result supplied",
        "recommendation": "run a network scan first, then re-run hardening checks",
    }


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    import json

    print(json.dumps(run_checks(), indent=2))
