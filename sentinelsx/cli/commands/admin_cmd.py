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

    prune_runs = action.add_parser(
        "prune-runs",
        help="delete old runs or clear their raw archives (dry-run unless --yes)",
    )
    prune_runs.add_argument(
        "--older-than",
        type=int,
        required=True,
        metavar="DAYS",
        help="cutoff in days on the run start time",
    )
    prune_runs.add_argument(
        "--raw-only",
        action="store_true",
        help="keep run rows and clear only scans.raw_result (safe space reclaim)",
    )
    prune_runs.add_argument("--module", help="only runs from this module")
    prune_runs.add_argument("--target", help="limit to targets starting with this prefix")
    prune_runs.add_argument("--yes", action="store_true", help="actually apply")
    prune_runs.add_argument(
        "--vacuum", action="store_true", help="VACUUM the database after applying"
    )
    prune_runs.add_argument("--json", action="store_true", help="machine-readable report")
    prune_runs.set_defaults(func=prune_runs_cmd)

    storage = action.add_parser(
        "storage", help="report database, run and raw-archive storage usage"
    )
    storage.add_argument("--json", action="store_true", help="machine-readable report")
    storage.set_defaults(func=storage_cmd)

    create_token = action.add_parser(
        "create-token", help="issue an API token for headless automation"
    )
    create_token.add_argument("--username", required=True)
    create_token.add_argument("--name", default="", help="label, e.g. 'ci'")
    create_token.add_argument(
        "--days", type=int, default=30, help="lifetime in days (0 = never expires)"
    )
    create_token.add_argument("--json", action="store_true")
    create_token.set_defaults(func=create_token_cmd)

    list_tokens = action.add_parser(
        "list-tokens", help="list API tokens (never the secret)"
    )
    list_tokens.add_argument("--username")
    list_tokens.add_argument("--json", action="store_true")
    list_tokens.set_defaults(func=list_tokens_cmd)

    revoke = action.add_parser("revoke-token", help="revoke an API token by id")
    revoke.add_argument("--id", type=int, required=True, dest="token_id")
    revoke.add_argument("--json", action="store_true")
    revoke.set_defaults(func=revoke_token_cmd)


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
        details = (
            f"deleted {deleted} finding(s) older than {days}d "
            f"(cutoff {cutoff.isoformat()})"
            + (f" target {args.target}*" if args.target else "")
            + (" only_dismissed" if args.only_dismissed else "")
        )
        try:
            log_event(user=_actor(), action="findings.prune", details=details)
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


def _human_bytes(value: int) -> str:
    """Render a byte count for terminal output."""
    size = float(max(0, int(value)))
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{int(value)} B"


def storage_cmd(args) -> int:
    """Report database size, run counts and raw-archive storage."""
    from ...core.runs import storage_stats
    from .._console import print_json, print_table, section

    try:
        stats = storage_stats()
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(str(exc))
        return 1
    if args.json:
        print_json(stats)
        return 0
    section("Storage")
    print_table(
        ["metric", "value"],
        [
            ("database file", _human_bytes(stats["database_bytes"])),
            ("runs", stats["runs"]),
            ("findings", stats["findings"]),
            ("findings linked to a run", stats["linked_findings"]),
            ("runs with a raw archive", stats["raw_runs"]),
            ("raw archive size", _human_bytes(stats["raw_bytes"])),
            ("oldest run", stats["oldest_run"] or "-"),
            ("newest run", stats["newest_run"] or "-"),
        ],
        title="run ledger",
    )
    return 0


def prune_runs_cmd(args) -> int:
    """Delete old run rows or clear their raw archive (dry-run by default)."""
    from datetime import datetime, timedelta, timezone

    from ...core import database
    from ...core.audit import log_event
    from ...core.runs import prune_runs as prune_run_ledger
    from .._console import print_json, warn

    days = int(args.older_than)
    if days < 1:
        error("--older-than must be at least 1 day")
        return 2
    module = (args.module or "").strip() or None
    target = (args.target or "").strip() or None
    if args.module is not None and module is None:
        error("--module must not be blank")
        return 2
    if args.target is not None and target is None:
        error("--target must not be blank")
        return 2
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    try:
        report = prune_run_ledger(
            cutoff,
            raw_only=bool(args.raw_only),
            module=module,
            target=target,
            dry_run=not args.yes,
        )
    except Exception as exc:  # noqa: BLE001 - surface DB errors
        error(str(exc))
        return 1
    payload = {
        **report,
        "older_than_days": days,
        "cutoff": cutoff.isoformat(),
        "module": module,
        "target": target,
    }
    if args.vacuum and args.yes:
        try:
            database.vacuum()
            payload["vacuumed"] = True
        except Exception as exc:  # noqa: BLE001 - the prune already succeeded
            payload["vacuumed"] = False
            payload["vacuum_error"] = str(exc)
    if report["changed"]:
        mode = "raw" if args.raw_only else "delete"
        details = (
            f"mode={mode} older_than={days}d matched={report['matched']} "
            f"changed={report['changed']} detached={report['detached_findings']} "
            f"vulns={report['deleted_vulnerabilities']}"
            + (f" module={module}" if module else "")
            + (f" target={target}*" if target else "")
        )
        try:
            log_event(user=_actor(), action="runs.prune", details=details)
            payload["audited"] = True
        except Exception as exc:  # noqa: BLE001 - never fail a completed prune
            payload["audited"] = False
            payload["audit_error"] = str(exc)
    if args.json:
        print_json(payload)
    elif args.yes:
        if args.raw_only:
            success(
                f"cleared the raw archive of {report['changed']} of "
                f"{report['matched']} run(s) older than {days} day(s) "
                f"(~{_human_bytes(report['freed_bytes'])} reclaimed)"
            )
        else:
            success(
                f"deleted {report['changed']} of {report['matched']} run(s) "
                f"older than {days} day(s); {report['detached_findings']} "
                f"finding(s) kept and unlinked"
            )
    else:
        action = "raw archive(s) cleared" if args.raw_only else "run(s) deleted"
        warn(
            f"dry run: {report['matched']} {action}, "
            f"~{_human_bytes(report['freed_bytes'])} freed "
            "(re-run with --yes to apply)"
        )
    return 0


def create_token_cmd(args) -> int:
    """Issue an API token and show the plaintext exactly once."""
    from ...core.audit import log_event
    from ...core.tokens import create_token
    from .._console import print_json, warn

    if args.days < 0:
        error("--days must be >= 0 (0 means no expiry)")
        return 2
    try:
        raw, token = create_token(args.username, name=args.name, days=args.days)
    except Exception as exc:  # noqa: BLE001 - unknown user, DB errors
        error(str(exc))
        return 1
    expires = token.expires_at.isoformat() if token.expires_at else None
    payload = {
        "id": token.id,
        "username": args.username,
        "name": token.name,
        "token": raw,
        "expires_at": expires,
    }
    try:
        log_event(
            user=_actor(),
            action="auth.token.create",
            details=(
                f"id={token.id} user={args.username} "
                f"name={token.name or '-'} expires={expires or 'never'}"
            ),
        )
    except Exception:  # noqa: BLE001 - auditing is best effort
        pass
    if args.json:
        print_json(payload)
        return 0
    success(
        f"API token #{token.id} created for '{args.username}' "
        f"(expires: {expires or 'never'})"
    )
    console.print(f"[bold]{raw}[/bold]")
    warn("store it now: only its hash is saved and it cannot be shown again")
    return 0


def list_tokens_cmd(args) -> int:
    """List API tokens with lifecycle metadata (never the secret)."""
    from ...core.tokens import list_tokens
    from .._console import print_json, print_table

    rows = list_tokens(getattr(args, "username", None))
    if args.json:
        print_json(rows)
        return 0
    if not rows:
        console.print("no API tokens")
        return 0
    print_table(
        ["id", "user", "name", "expires", "last used", "revoked"],
        [
            [
                row["id"],
                row["username"] or "-",
                row["name"] or "-",
                (row["expires_at"] or "never")[:10]
                if row["expires_at"]
                else "never",
                (row["last_used_at"] or "-")[:16].replace("T", " ")
                if row["last_used_at"]
                else "-",
                "yes" if row["revoked"] else "no",
            ]
            for row in rows
        ],
    )
    return 0


def revoke_token_cmd(args) -> int:
    """Revoke one API token by id."""
    from ...core.audit import log_event
    from ...core.tokens import revoke_token
    from .._console import print_json

    token_id = int(args.token_id)
    if not revoke_token(token_id):
        error(f"no API token with id {token_id}")
        return 1
    try:
        log_event(
            user=_actor(),
            action="auth.token.revoke",
            details=f"id={token_id}",
        )
    except Exception:  # noqa: BLE001 - auditing is best effort
        pass
    if args.json:
        print_json({"id": token_id, "revoked": True})
    else:
        success(f"API token #{token_id} revoked")
    return 0


# -- helpers ---------------------------------------------------------------


def _actor() -> str:
    """Best-effort local actor name for CLI audit events."""
    import os

    return os.environ.get("USERNAME") or os.environ.get("USER") or "cli"


def _parse_secrets(pairs: list) -> dict:
    secrets = {}
    for pair in pairs:
        if "=" not in pair:
            raise ValueError(f"invalid --secret {pair!r} (expected KEY=VALUE)")
        key, _, value = pair.partition("=")
        secrets[key.strip()] = value
    return secrets
