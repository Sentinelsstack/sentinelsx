"""Audit logging helper for SentinelsX.

:func:`get_audit_logger` returns a configured :class:`AuditLogger` writing to
``logs/audit.log``. The HMAC signing key is obtained from the encrypted vault
when it has been unlocked and holds ``audit_hmac_key``; otherwise a local
development key is generated once (``config/audit_hmac.key``) so that logs stay
verifiable across runs even before the vault is provisioned.

The returned logger is cached per process, so all modules share one chain.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from .config import Vault
from .crypto import generate_secret
from .logger import AuditLogger
from .utils import data_path

#: Module-level cache so the whole process appends to one chained log.
_logger: Optional[AuditLogger] = None


def get_audit_logger(
    vault: Optional[Vault] = None,
    vault_password: Optional[str] = None,
    force_new: bool = False,
) -> AuditLogger:
    """Return a shared :class:`AuditLogger` (vault key preferred).

    Args:
        vault: An already-unlocked :class:`Vault` (from ``core.config``).
        vault_password: Master password; used to unlock the default vault and
            read/derive ``audit_hmac_key``.
        force_new: Rebuild the logger (useful in tests to reset the chain).

    Returns:
        An :class:`AuditLogger` pointed at ``logs/audit.log``.
    """
    global _logger
    if _logger is not None and not force_new:
        return _logger

    key = _resolve_hmac_key(vault=vault, vault_password=vault_password)
    log_path = data_path("logs", "audit.log")
    _logger = AuditLogger(log_path, key)
    return _logger


def _resolve_hmac_key(
    vault: Optional[Vault] = None,
    vault_password: Optional[str] = None,
) -> bytes:
    """Return the audit HMAC key from the vault, or a local dev key.

    The vault is used when it is already unlocked or when a master password is
    supplied. If the vault does not hold ``audit_hmac_key`` yet, a fresh key is
    generated and stored so all runs share the same signing key.
    """
    use_vault: Optional[Vault] = vault
    if use_vault is None and vault_password is not None:
        path = data_path("config", "vault.enc")
        if path.exists():
            candidate = Vault(path)
            if candidate.unlock(vault_password):
                use_vault = candidate

    if use_vault is not None and not use_vault.locked:
        key = use_vault.get("audit_hmac_key")
        if key is None:
            key = generate_secret().hex()
            use_vault.set("audit_hmac_key", key)
        return bytes.fromhex(str(key))

    key_file = data_path("config", "audit_hmac.key")
    if key_file.exists():
        return bytes.fromhex(key_file.read_text(encoding="utf-8").strip())

    key = generate_secret()
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_text(key.hex(), encoding="utf-8")
    return key


def log_event(
    user: str,
    action: str,
    details: str = "",
    ip: str = "127.0.0.1",
    vault: Optional[Vault] = None,
    vault_password: Optional[str] = None,
) -> dict:
    """Log an event through the shared audit logger (best-effort)."""
    return get_audit_logger(vault=vault, vault_password=vault_password).log_event(
        user, action, details, ip
    )