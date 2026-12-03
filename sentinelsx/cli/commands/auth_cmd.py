"""Authentication CLI command (``sentinelsx auth``).

Creates the local login session that turns the interactive CLI into a
role-aware tool.  Without a session the CLI keeps its historical behaviour
(local shell access is already equivalent to admin); once
``sentinelsx auth login`` succeeds, every command is checked against
:data:`sentinelsx.core.auth.COMMAND_MIN_ROLE` and denials are audited.

Sessions are stored in ``config/cli_session.json`` with owner-only
permissions and can be revoked remotely: the token is written to the
``sessions`` table at login and marked revoked by ``auth logout``.
"""

from __future__ import annotations

import getpass

from ...core.auth import (
    cli_login,
    cli_logout,
    cli_session_path,
    load_cli_session,
)
from .._console import console, error, print_json, success


def add_parser(subparsers) -> None:
    """Register the ``auth`` subcommand."""
    parser = subparsers.add_parser(
        "auth",
        help="log in/out of the local CLI session (enables RBAC)",
        description=(
            "Authenticate the CLI against the local user database. After a "
            "successful login every command is authorised against the "
            "account's role; `auth logout` revokes the token so it cannot be "
            "reused even though the JWT itself has not expired."
        ),
    )
    action = parser.add_subparsers(dest="action", required=True, metavar="ACTION")

    login = action.add_parser("login", help="authenticate and store a session")
    login.add_argument("--username", required=True, help="account name")
    login.add_argument(
        "--password",
        help="plaintext password (prompted securely when omitted)",
    )
    login.set_defaults(func=login_cmd)

    logout = action.add_parser("logout", help="revoke and remove the session")
    logout.set_defaults(func=logout_cmd)

    whoami = action.add_parser("whoami", help="show the current CLI identity")
    whoami.add_argument("--json", action="store_true", help="machine-readable output")
    whoami.set_defaults(func=whoami_cmd)


def _audit(action: str, details: str, user: str = "cli") -> None:
    """Append an audit entry (logging must never break login/logout)."""
    try:
        from ...core.audit import log_event

        log_event(user=user, action=action, details=details, ip="local")
    except Exception:  # noqa: BLE001 - best effort
        pass


def login_cmd(args) -> int:
    """Authenticate and persist the local session. Returns an exit code."""
    username = str(getattr(args, "username", "") or "").strip()
    password = getattr(args, "password", None)
    if password is None:
        try:
            password = getpass.getpass(f"password for {username}: ")
        except (EOFError, KeyboardInterrupt):
            error("login cancelled")
            return 1
    try:
        user = cli_login(username, str(password))
    except PermissionError:
        _audit("auth.cli.login.failed", f"user={username!r}", user=username or "cli")
        error("invalid credentials")
        return 1
    except Exception as exc:  # noqa: BLE001 - surface DB/config problems clearly
        error(f"login failed: {exc}")
        return 1
    _audit(
        "auth.cli.login.ok",
        f"user={user.username} role={user.role}",
        user=str(user.username),
    )
    success(f"logged in as {user.username} ({user.role})")
    console.print(f"[dim]session: {cli_session_path()}[/dim]")
    return 0


def logout_cmd(args) -> int:
    """Revoke and delete the local session. Returns an exit code."""
    user = load_cli_session()
    username = str(user.username) if user is not None else "anonymous"
    removed = cli_logout()
    _audit("auth.cli.logout", f"user={username}", user=username)
    if removed:
        success(f"logged out ({username})")
    else:
        console.print("[dim]no local session to remove[/dim]")
    return 0


def whoami_cmd(args) -> int:
    """Print the identity behind the stored session. Returns an exit code."""
    user = load_cli_session()
    if user is None:
        if getattr(args, "json", False):
            print_json({"authenticated": False})
        else:
            console.print("[dim]not logged in (local shell access, no RBAC)[/dim]")
        return 1
    payload = {
        "authenticated": True,
        "username": user.username,
        "role": user.role,
        "session_file": str(cli_session_path()),
    }
    if getattr(args, "json", False):
        print_json(payload)
    else:
        console.print(f"{user.username} ({user.role})")
    return 0


__all__ = ["add_parser", "login_cmd", "logout_cmd", "whoami_cmd"]
