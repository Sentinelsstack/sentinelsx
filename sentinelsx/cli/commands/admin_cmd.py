"""Admin CLI command (``sentinelsx admin``).

Handles user management and vault setup/unlock. The vault is AES-256-GCM
encrypted with a key derived from the master password (PBKDF2).
"""

from __future__ import annotations

from ...core.auth import create_user, validate_role
from ...core.config import Vault
from ...core.database import init_db
from ...core.utils import data_path
from .._console import console, error, success


def add_parser(subparsers) -> None:
    """Register the ``admin`` subcommand."""
    parser = subparsers.add_parser("admin", help="user management and vault setup")
    action = parser.add_subparsers(dest="action", required=True, metavar="ACTION")

    create = action.add_parser("create-user", help="create a user account")
    create.add_argument("--username", required=True)
    create.add_argument("--password", required=True, help="plaintext password")
    create.add_argument(
        "--role", default="viewer", choices=["admin", "operator", "viewer"]
    )
    create.set_defaults(func=create_user_cmd)

    vault = action.add_parser("init-vault", help="create the encrypted secrets vault")
    vault.add_argument("--master-password", required=True)
    vault.add_argument(
        "--secret",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="initial secret (repeatable)",
    )
    vault.set_defaults(func=init_vault_cmd)

    unlock = action.add_parser(
        "unlock-vault", help="unlock the vault with the master password"
    )
    unlock.add_argument("--master-password", required=True)
    unlock.set_defaults(func=unlock_vault_cmd)

    keygen = action.add_parser(
        "generate-keys", help="generate JWT/audit secrets into the vault"
    )
    keygen.add_argument("--master-password", required=True)
    keygen.set_defaults(func=generate_keys_cmd)

    rotate = action.add_parser(
        "rotate-audit-key",
        help="archive the audit chain and start a new one with a fresh key",
    )
    rotate.add_argument(
        "--master-password",
        default=None,
        help="master password (to mirror the new key into the vault)",
    )
    rotate.set_defaults(func=rotate_audit_key_cmd)

    verify = action.add_parser(
        "verify-audit", help="verify the HMAC chain of the audit log"
    )
    verify.add_argument(
        "--log",
        metavar="PATH",
        help="audit log to verify (default: the live logs/audit.log)",
    )
    verify.add_argument(
        "--key-file",
        metavar="PATH",
        help=(
            "signing key for an archived chain (rotate-audit-key keeps a "
            "copy); defaults to the live key/vault"
        ),
    )
    verify.add_argument(
        "--master-password",
        default=None,
        help="master password to read the signing key from the vault",
    )
    verify.add_argument("--json", action="store_true", help="machine-readable output")
    verify.set_defaults(func=verify_audit_cmd)

    prune = action.add_parser(
        "prune",
        help="delete findings older than N days (dry-run unless --yes)",
    )
    prune.add_argument(
        "--older-than",
        type=int,
        required=True,
        metavar="DAYS",
        help="cutoff in days on last_seen_at (fallback: discovered_at)",
    )
    prune.add_argument("--target", help="limit to targets starting with this prefix")
    prune.add_argument(
        "--only-dismissed",
        action="store_true",
        help="only delete false_positive/accepted/closed findings",
    )
    prune.add_argument("--yes", action="store_true", help="actually delete")
    prune.add_argument(
        "--vacuum", action="store_true", help="VACUUM the database after deleting"
    )
    prune.add_argument("--json", action="store_true", help="machine-readable report")
    prune.set_defaults(func=prune_cmd)


def run(args) -> int:
    """Dispatch to the chosen admin sub-action and return its exit code."""
    result = args.func(args)
    return 0 if result is None else int(result)


# -- actions ---------------------------------------------------------------


def create_user_cmd(args) -> int:
    """Create a user with a bcrypt-hashed password."""
    try:
        init_db()
        validate_role(args.role)
        user = create_user(args.username, args.password, args.role)
    except Exception as exc:  # noqa: BLE001 - surface DB/validation errors
        error(str(exc))
        return 1
    success(f"user '{user.username}' created with role '{user.role}'")
    return 0


def init_vault_cmd(args) -> int:
    """Create the vault file with the given master password."""
    vault = Vault(data_path("config", "vault.enc"))
    try:
        secrets = _parse_secrets(args.secret)
        vault.create(args.master_password, secrets)
    except Exception as exc:  # noqa: BLE001
        error(str(exc))
        return 1
    success(f"vault created at {vault.path}")
    return 0


def unlock_vault_cmd(args) -> int:
    """Unlock the vault and report the stored secret names."""
    vault = Vault(data_path("config", "vault.enc"))
    if not vault.exists():
        error("no vault exists yet - run 'sentinelsx admin init-vault' first")
        return 1
    if not vault.unlock(args.master_password):
        error(
            "wrong master password or corrupt vault"
            + (f" ({vault.last_error})" if vault.last_error else "")
        )
        return 1
    console.print(
        f"vault unlocked; stored secrets: {', '.join(vault.keys()) or '(none)'}"
    )
    return 0


def generate_keys_cmd(args) -> int:
    """Generate JWT + audit HMAC secrets and store them in the vault."""
    from ...core.crypto import generate_secret

    vault = Vault(data_path("config", "vault.enc"))
    if not vault.exists():
        error("no vault exists yet - run 'sentinelsx admin init-vault' first")
        return 1
    if not vault.unlock(args.master_password):
        error(
            "wrong master password"
            + (f" ({vault.last_error})" if vault.last_error else "")
        )
        return 1
    for name in ("jwt_secret", "audit_hmac_key"):
        if vault.get(name) is None:
            vault.set(name, generate_secret().hex())
    success(f"secrets ready: {', '.join(n for n in ('jwt_secret', 'audit_hmac_key'))}")
    return 0


def rotate_audit_key_cmd(args) -> int:
    """Archive the audit log and start a new chain with a fresh signing key."""
    from ...core.audit import rotate_key

    try:
        archive, key_file = rotate_key(vault_password=args.master_password)
    except Exception as exc:  # noqa: BLE001
        error(str(exc))
        return 1
    if archive is not None:
        success(f"previous audit chain archived at {archive}")
    else:
        success("no previous audit chain to archive")
    success(f"new audit signing key written to {key_file}")
    console.print(
        "[dim]the old chain keeps its archived key - verify it with "
        "'sentinelsx admin verify-audit --log <archive> --key-file <key archive>'[/dim]"
    )
    return 0


def verify_audit_cmd(args) -> int:
    """Verify the audit chain and exit non-zero when it was tampered with."""
    from pathlib import Path

    from ...core.audit import verify_log
    from .._console import print_json

    log_path = Path(args.log) if getattr(args, "log", None) else data_path(
        "logs", "audit.log"
    )
    if not log_path.exists():
        error(f"no audit log at {log_path}")
        return 1
    try:
        ok, message, entries = verify_log(
            log_path,
            key_file=getattr(args, "key_file", None),
            vault_password=getattr(args, "master_password", None),
        )
    except Exception as exc:  # noqa: BLE001 - missing/unreadable key or log
        error(f"could not verify {log_path}: {exc}")
        return 1
    payload = {
        "ok": ok,
        "log": str(log_path),
        "entries": entries,
        "message": message,
    }
    if getattr(args, "json", False):
        print_json(payload)
    elif ok:
        success(f"audit chain intact: {entries} entrie(s) verified")
    else:
        error(f"audit chain BROKEN: {message}")
    return 0 if ok else 1


def prune_cmd(args) -> int:
    """Delete findings whose last observation is older than the cutoff."""
    import os
    from datetime import datetime, timedelta, timezone

    from ...core import database
    from ...core.audit import log_event
    from ...core.findings import prune_findings
    from .._console import print_json, warn

    days = int(args.older_than)
    if days < 1:
        error("--older-than must be at least 1 day")
        return 2
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    try:
        matched, deleted = prune_findings(
            cutoff,
            target=args.target,
            only_dismissed=bool(args.only_dismissed),
            dry_run=not args.yes,
        )
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(str(exc))
        return 1
    payload: dict = {
        "dry_run": not args.yes,
        "older_than_days": days,
        "cutoff": cutoff.isoformat(),
        "target": args.target,
        "only_dismissed": bool(args.only_dismissed),
        "matched": matched,
        "deleted": deleted,
    }
    if args.vacuum and args.yes:
        try:
            database.vacuum()
            payload["vacuumed"] = True
        except Exception as exc:  # noqa: BLE001 - the delete already succeeded
            payload["vacuumed"] = False
            payload["vacuum_error"] = str(exc)
    if deleted:
        actor = os.environ.get("USERNAME") or os.environ.get("USER") or "cli"
        details = (
            f"deleted {deleted} finding(s) older than {days}d "
            f"(cutoff {cutoff.isoformat()})"
            + (f" target {args.target}*" if args.target else "")
            + (" only_dismissed" if args.only_dismissed else "")
        )
        try:
            log_event(user=actor, action="findings.prune", details=details)
            payload["audited"] = True
        except Exception as exc:  # noqa: BLE001 - never fail a completed delete
            payload["audited"] = False
            payload["audit_error"] = str(exc)
    if args.json:
        print_json(payload)
    elif args.yes:
        success(
            f"deleted {deleted} of {matched} matching finding(s) "
            f"older than {days} day(s)"
        )
    else:
        warn(
            f"dry run: {matched} finding(s) would be deleted "
            "(re-run with --yes to apply)"
        )
    return 0


# -- helpers ---------------------------------------------------------------


def _parse_secrets(pairs: list) -> dict:
    secrets = {}
    for pair in pairs:
        if "=" not in pair:
            raise ValueError(f"invalid --secret {pair!r} (expected KEY=VALUE)")
        key, _, value = pair.partition("=")
        secrets[key.strip()] = value
    return secrets
