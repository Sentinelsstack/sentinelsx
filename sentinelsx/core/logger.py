"""Tamper-evident audit logging for SentinelsX.

The :class:`AuditLogger` appends one JSON object per event to a log file. Every
entry carries:

* ``timestamp`` (UTC ISO-8601), ``user``, ``action``, ``details``, ``ip``
* ``prev_hash`` - the HMAC of the *previous* entry (the genesis entry uses
  ``"0" * 64``)
* ``hmac`` - HMAC-SHA256 over ``prev_hash + canonical(entry)`` using a secret
  key held in the vault

Because every entry chains to the previous one, altering or deleting any record
breaks the chain and is detectable with :meth:`AuditLogger.verify_chain`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

#: The genesis previous-hash value for the first entry in a log file.
GENESIS = "0" * 64


def _canonical(entry: dict) -> str:
    """Deterministic, sorted serialisation of an entry (without its hmac)."""
    payload = dict(entry)
    payload.pop("hmac", None)
    return json.dumps(
        payload, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    )


class AuditLogger:
    """Appends and verifies signed, chained audit events.

    Args:
        log_path: Path to the audit log file (created if missing).
        hmac_key: Secret key used to sign entries (bytes). Obtain from the
            vault (``"audit_hmac_key"``); generate once at install time.
    """

    def __init__(self, log_path, hmac_key: bytes) -> None:
        self.log_path = Path(log_path)
        if not hmac_key or not isinstance(hmac_key, bytes):
            raise ValueError("hmac_key must be non-empty bytes")
        self._key = hmac_key
        self._prev_hash = GENESIS
        #: Serialises appends so concurrent writers cannot share a prev_hash
        #: (which would make an untampered log look broken).
        self._lock = threading.Lock()
        self._load_tail()

    # -- writing -----------------------------------------------------------

    def log_event(
        self,
        user: str,
        action: str,
        details: str = "",
        ip: str = "0.0.0.0",
    ) -> dict:
        """Append a signed audit event and return the stored entry.

        Args:
            user: Username performing the action (or ``"system"``).
            action: Machine-readable action name, e.g. ``"scan.start"``.
            details: Human-readable context.
            ip: Source IP of the action.
        """
        entry: dict = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "user": user,
            "action": action,
            "details": str(details),
            "ip": str(ip),
        }
        with self._lock:
            entry["prev_hash"] = self._prev_hash
            entry["hmac"] = self._sign(entry)

            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            with self.log_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            self._prev_hash = entry["hmac"]
        return entry

    def _sign(self, entry: dict) -> str:
        message = (entry["prev_hash"] + _canonical(entry)).encode("utf-8")
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    # -- verification ------------------------------------------------------

    def verify_chain(self) -> tuple[bool, str]:
        """Verify the integrity of the whole log.

        Returns:
            ``(True, "ok")`` if every entry is signed correctly and the chain
            is unbroken, otherwise ``(False, reason)``.
        """
        if not self.log_path.exists():
            return True, "empty log"
        prev = GENESIS
        line_no = 0
        try:
            with self.log_path.open("r", encoding="utf-8") as fh:
                for line in fh:
                    line_no += 1
                    line = line.strip()
                    if not line:
                        continue
                    entry = json.loads(line)
                    expected = hmac.new(
                        self._key,
                        (entry["prev_hash"] + _canonical(entry)).encode("utf-8"),
                        hashlib.sha256,
                    ).hexdigest()
                    if entry["hmac"] != expected:
                        return False, f"line {line_no}: signature mismatch"
                    if entry["prev_hash"] != prev:
                        return False, f"line {line_no}: broken chain link"
                    prev = entry["hmac"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            return False, f"line {line_no}: malformed entry ({exc})"
        return True, "ok"

    def read_entries(self) -> list:
        """Return all parsed entries (for reporting/analysis).

        Malformed lines are skipped rather than raising: a corrupted log is
        reported by :meth:`verify_chain`, and forensic tooling should still be
        able to read the intact entries around the damage.
        """
        if not self.log_path.exists():
            return []
        entries = []
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return entries

    # -- internal ----------------------------------------------------------

    def _load_tail(self) -> None:
        """Track the last entry's HMAC so the chain continues across restarts."""
        if not self.log_path.exists():
            return
        last_hash = self._prev_hash
        with self.log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    last_hash = json.loads(line).get("hmac", last_hash)
                except json.JSONDecodeError:
                    continue
        self._prev_hash = last_hash


if __name__ == "__main__":  # pragma: no cover - manual smoke test
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        key = b"k" * 32
        log = AuditLogger(Path(tmp) / "audit.log", key)
        log.log_event("admin", "scan.start", "nmap-like scan on 192.168.1.1")
        log.log_event("operator", "auth.login", "operator logged in")
        ok, msg = log.verify_chain()
        print("chain ok:", ok, msg)
