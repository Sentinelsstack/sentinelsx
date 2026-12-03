"""Audit logging helper for SentinelsX.

:func:`get_audit_logger` returns a configured :class:`AuditLogger` writing to
``logs/audit.log``. The HMAC signing key is obtained from the encrypted vault
when it has been unlocked and holds ``audit_hmac_key``; otherwise a local
development key is generated once (``config/audit_hmac.key``) so that logs stay
verifiable across runs even before the vault is provisioned.

The returned logger is cached per process, so all modules share one chain.
Every event is also mirrored into the ``audit_log`` database table (best
effort) so audit trails are queryable and joinable to users; the signed file
chain remains the authoritative, tamper-evident record.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import Vault
from .crypto import generate_secret
from .logger import AuditLogger
from .utils import data_path, restrict_permissions

#: Module-level cache so the whole process appends to one chained log.
_logger: AuditLogger | None = None


def get_audit_logger(
    vault: Vault | None = None,
    vault_password: str | None = None,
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


def rotate_key(vault_password: str | None = None) -> tuple[Path | None, Path]:
    """Archive the current audit chain and start a new one with a fresh key.

    Use this after the signing key may have been exposed (e.g. it was
    committed to a repository or copied to another machine).  The previous log
    is kept next to the original with a timestamp suffix so it stays
    available for forensics; it simply cannot be verified with the new key.

    Returns:
        ``(archived_log_path_or_None, new_key_file)``.

    The *old* signing key is archived next to the log
    (``audit_hmac.key.<stamp>.bak``) so ``sentinelsx admin verify-audit
    --log <archive> --key-file <archived key>`` can still prove the old chain.
    """
    global _logger
    log_path = data_path("logs", "audit.log")
    archive: Path | None = None
    key_archive: Path | None = None
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    if log_path.exists():
        archive = log_path.with_name(f"{log_path.name}.{stamp}.bak")
        log_path.replace(archive)

    key = generate_secret()
    key_file = data_path("config", "audit_hmac.key")
    if key_file.exists():
        # Keep the key that signed the archived chain, otherwise the archive
        # can never be verified again (forensics need both halves).
        key_archive = key_file.with_name(f"{key_file.name}.{stamp}.bak")
        key_file.replace(key_archive)
    _write_key_file(key_file, key)

    # Mirror the new key into the vault so both sources stay in sync.
    vault_file = data_path("config", "vault.enc")
    if vault_file.exists():
        vault = Vault(vault_file)
        if vault_password and vault.unlock(vault_password):
            vault.set("audit_hmac_key", key.hex())

    _logger = None  # force a rebuild with the new key
    return archive, key_file


def _resolve_hmac_key(
    vault: Vault | None = None,
    vault_password: str | None = None,
) -> bytes:
    """Return the audit HMAC key, keeping the vault and the local file in sync.

    The signing key must be *one* key for the whole chain - a vault key and a
    file key that differ make the chain unverifiable from the point where the
    source changed.  Resolution order:

    1. the vault's ``audit_hmac_key`` when a vault is available;
    2. otherwise the local ``config/audit_hmac.key``;
    3. a fresh key (written to the file, and mirrored into the vault when one
       is available).

    When the vault does not hold a key yet, the existing file key is
    *adopted* rather than replaced, so provisioning the vault never
    invalidates the chain written so far.
    """
    use_vault: Vault | None = vault
    if use_vault is None and vault_password is not None:
        path = data_path("config", "vault.enc")
        if path.exists():
            candidate = Vault(path)
            if candidate.unlock(vault_password):
                use_vault = candidate

    key_file = data_path("config", "audit_hmac.key")
    file_key: bytes | None = None
    if key_file.exists():
        try:
            file_key = bytes.fromhex(key_file.read_text(encoding="utf-8").strip())
        except ValueError:
            file_key = None

    if use_vault is not None and not use_vault.locked:
        stored = use_vault.get("audit_hmac_key")
        if stored is not None:
            return bytes.fromhex(str(stored))
        if file_key is not None:
            # Adopt the key that already signed the existing chain.
            use_vault.set("audit_hmac_key", file_key.hex())
            return file_key
        key = generate_secret()
        use_vault.set("audit_hmac_key", key.hex())
        _write_key_file(key_file, key)
        return key

    if file_key is not None:
        return file_key

    key = generate_secret()
    _write_key_file(key_file, key)
    return key


def _write_key_file(key_file: Path, key: bytes) -> None:
    """Persist the local audit key with owner-only permissions."""
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_text(key.hex(), encoding="utf-8")
    restrict_permissions(key_file)


def log_event(
    user: str,
    action: str,
    details: str = "",
    ip: str = "127.0.0.1",
    vault: Vault | None = None,
    vault_password: str | None = None,
) -> dict:
    """Log an event through the shared audit logger (best-effort)."""
    entry = get_audit_logger(vault=vault, vault_password=vault_password).log_event(
        user, action, details, ip
    )
    _persist_entry(entry)
    return entry


def _parse_timestamp(value: Any) -> datetime:
    """Parse a logger timestamp (ISO-8601, possibly ``Z``) into an aware dt."""
    if isinstance(value, datetime):
        parsed = value
    else:
        text = str(value or "").strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError:
            parsed = datetime.now(timezone.utc)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _persist_entry(entry: dict) -> None:
    """Mirror one signed entry into the ``audit_log`` table (best effort).

    The database is only written when it has already been initialised: audit
    logging must never bootstrap or reconfigure the engine (tests point it at
    a temporary URL).  Failures are swallowed because the file chain - not the
    table - is the authoritative record.
    """
    try:
        from . import database

        if database.SessionLocal is None:
            return
        session = database.get_session()
        try:
            username = str(entry.get("user") or "")
            user_id = None
            if username and username not in ("anonymous", "operator", "cli"):
                row = (
                    session.query(database.User)
                    .filter_by(username=username)
                    .first()
                )
                if row is not None:
                    user_id = row.id
            session.add(
                database.AuditLog(
                    timestamp=_parse_timestamp(entry.get("timestamp")),
                    user_id=user_id,
                    action=str(entry.get("action") or "")[:128],
                    details=str(entry.get("details") or ""),
                    ip=str(entry.get("ip") or "0.0.0.0")[:45],
                    hmac=str(entry.get("hmac") or "")[:64],
                )
            )
            session.commit()
        finally:
            session.close()
    except Exception:  # noqa: BLE001 - mirroring must never break logging
        pass


def verify_log(
    log_path: Path | str | None = None,
    key_file: Path | str | None = None,
    vault_password: str | None = None,
) -> tuple[bool, str, int]:
    """Verify the HMAC chain of one audit log.

    Args:
        log_path: Log to verify (default: the live ``logs/audit.log``).
        key_file: Signing key for an *archived* chain (hex, as written by
            rotation).  Defaults to the live ``config/audit_hmac.key`` -
            or the vault key when a master password is supplied.
        vault_password: Master password to read the key from the vault.

    Returns:
        ``(ok, message, entries)``; a missing log is reported as ok with zero
        entries (an empty chain is trivially intact).
    """
    path = Path(log_path) if log_path is not None else data_path("logs", "audit.log")
    if key_file is not None:
        raw = Path(key_file).read_text(encoding="utf-8").strip()
        try:
            key = bytes.fromhex(raw)
        except ValueError:
            key = raw.encode("utf-8")
    else:
        key = _resolve_hmac_key(vault_password=vault_password)
    logger = AuditLogger(path, key)
    ok, message = logger.verify_chain()
    return ok, message, len(logger.read_entries())
