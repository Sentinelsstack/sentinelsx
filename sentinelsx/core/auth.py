"""Authentication, authorisation and user management for SentinelsX.

Implements:
    * bcrypt password hashing / verification
    * user creation, authentication and deactivation
    * JWT session-token generation and validation (PyJWT, HS256)
    * a role-based access control (RBAC) decorator

Role model:
    ``admin`` > ``operator`` > ``viewer``. ``require_role`` grants access when
    the current user's level is >= the required level (admins may do anything).
"""

from __future__ import annotations

import contextvars
import datetime
import functools
import hashlib
import json
from collections.abc import Callable
from typing import Any

import bcrypt
import jwt

from . import database
from .database import Session, User, get_session
from .utils import VALID_ROLES, data_path, restrict_permissions

#: Ordered role hierarchy (higher = more privilege).
ROLE_LEVEL = {"viewer": 1, "operator": 2, "admin": 3}

#: Default JWT lifetime in hours.
TOKEN_EXPIRY_HOURS = 8

#: Holds the authenticated :class:`User` for the current context. The CLI sets
#: this after login so the RBAC decorator can enforce permissions.
current_user: contextvars.ContextVar = contextvars.ContextVar(
    "sentinelsx_current_user", default=None
)


def set_current_user(user: User | None) -> None:
    """Set the authenticated user for the current context (or clear it)."""
    current_user.set(user)


def get_current_user() -> User | None:
    """Return the authenticated user for the current context."""
    return current_user.get()


def validate_role(role: str) -> str:
    """Validate a role name against the allowed set.

    Raises:
        ValueError: If the role is unknown.
    """
    role = (role or "").strip().lower()
    if role not in VALID_ROLES:
        raise ValueError(
            f"invalid role '{role}' (choose from {', '.join(VALID_ROLES)})"
        )
    return role


def hash_password(password: str) -> str:
    """Hash a password with bcrypt (automatic salt, ~12 rounds).

    Args:
        password: Plaintext password (never stored).

    Returns:
        ASCII bcrypt hash string.

    Raises:
        ValueError: If the password is empty or contains a NUL byte.
    """
    if not password:
        raise ValueError("password must not be empty")
    if "\x00" in password:
        raise ValueError("password must not contain NUL bytes")
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("ascii")


def verify_password(password: str, hashed: str) -> bool:
    """Verify *password* against a bcrypt hash.

    Returns ``False`` (never raises) on any mismatch.
    """
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("ascii"))
    except (ValueError, TypeError):
        return False


def create_user(
    username: str,
    password: str,
    role: str = "viewer",
    session: Any = None,
) -> User:
    """Create a new user with a bcrypt-hashed password.

    Args:
        username: Unique username (trimmed).
        password: Plaintext password.
        role: One of ``admin``/``operator``/``viewer``.
        session: Optional SQLAlchemy session (a new one is used otherwise).

    Returns:
        The persisted :class:`User`.

    Raises:
        ValueError: If the username already exists or the role is invalid.
    """
    username = (username or "").strip()
    role = validate_role(role)
    if not username:
        raise ValueError("username must not be empty")

    owns_session = session is None
    s = session or get_session()
    try:
        if s.query(User).filter_by(username=username).first():
            raise ValueError(f"user '{username}' already exists")
        user = User(username=username, password_hash=hash_password(password), role=role)
        s.add(user)
        s.commit()
        s.refresh(user)
        return user
    finally:
        if owns_session:
            s.close()


def authenticate(username: str, password: str, session: Any = None) -> User | None:
    """Authenticate *username*/*password* and return the :class:`User`.

    Returns ``None`` if the credentials are wrong or the user is inactive.
    """
    username = (username or "").strip()
    owns_session = session is None
    s = session or get_session()
    try:
        user = s.query(User).filter_by(username=username).first()
        if user is None or not user.is_active:
            return None
        if not verify_password(password, user.password_hash):
            return None
        return user
    finally:
        if owns_session:
            s.close()


def deactivate_user(username: str, session: Any = None) -> bool:
    """Deactivate a user account (soft disable). Returns ``True`` on success."""
    owns_session = session is None
    s = session or get_session()
    try:
        user = s.query(User).filter_by(username=username).first()
        if user is None:
            return False
        user.is_active = False
        s.commit()
        return True
    finally:
        if owns_session:
            s.close()


def generate_token(
    user_id: int,
    role: str,
    secret_key: str,
    expires_hours: int = TOKEN_EXPIRY_HOURS,
) -> str:
    """Generate a signed JWT for a user.

    Args:
        user_id: The user's database id (included as ``sub``).
        role: The user's role (included in the ``role`` claim).
        secret_key: HMAC signing secret (from the vault/config).
        expires_hours: Token lifetime.

    Returns:
        A compact JWT string.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    payload = {
        "sub": str(user_id),
        "role": role,
        "iat": now,
        "exp": now + datetime.timedelta(hours=expires_hours),
    }
    return jwt.encode(payload, secret_key, algorithm="HS256")


def verify_token(token: str, secret_key: str) -> dict:
    """Validate a JWT and return its payload.

    Raises:
        jwt.PyJWTError: If the token is expired, malformed or not signed with
            the expected key.
    """
    return jwt.decode(token, secret_key, algorithms=["HS256"])


def require_role(required_role: str) -> Callable:
    """RBAC decorator: require the current user to have *required_role* (or higher).

    Reads the authenticated user from the :data:`current_user` context variable.
    Admins satisfy every role; operators satisfy ``operator`` and ``viewer``;
    viewers only satisfy ``viewer``.

    Raises:
        PermissionError: If no user is set in the context, or their role is
            insufficient.
    """
    required = validate_role(required_role)
    required_level = ROLE_LEVEL[required]

    def decorator(func: Callable) -> Callable:
        @functools.wraps(func)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            user = current_user.get()
            if user is None:
                raise PermissionError("no authenticated user in context: log in first")
            if ROLE_LEVEL.get(user.role, 0) < required_level:
                raise PermissionError(
                    f"role '{user.role}' lacks permission for '{required_role}' action"
                )
            return func(*args, **kwargs)

        return wrapper

    return decorator


def record_session(
    user_id: int, token: str, expires_at: datetime.datetime, session: Any = None
) -> Session:
    """Persist an issued token so it can be revoked/audited.

    Only a SHA-256 digest of *token* is stored, so a database leak does not
    expose live credentials.
    """
    owns_session = session is None
    s = session or get_session()
    try:
        entry = Session(
            user_id=user_id,
            token=hashlib.sha256(token.encode("utf-8")).hexdigest(),
            expires_at=expires_at,
        )
        s.add(entry)
        s.commit()
        return entry
    finally:
        if owns_session:
            s.close()


# -- session revocation ----------------------------------------------------


def revoke_session(token: str, session: Any = None) -> bool:
    """Mark the stored session for *token* as revoked.

    Returns ``True`` when a session row existed (and is now revoked).  The
    token is matched by its SHA-256 digest, exactly as stored at login.
    """
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    owns_session = session is None
    s = session or get_session()
    try:
        row = s.query(Session).filter_by(token=digest).first()
        if row is None:
            return False
        if not row.revoked:
            row.revoked = True
            s.commit()
        return True
    finally:
        if owns_session:
            s.close()


def session_is_active(token: str, session: Any = None) -> bool:
    """Return ``True`` when *token* is not revoked and its session is live.

    A token without a stored session row is accepted (legacy logins and the
    best-effort session write in :func:`record_session`); the JWT signature and
    expiry remain the authoritative check in that case.
    """
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    owns_session = session is None
    s = session or get_session()
    try:
        row = s.query(Session).filter_by(token=digest).first()
        if row is None:
            return True
        if row.revoked:
            return False
        expires = row.expires_at
        if expires is not None:
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=datetime.timezone.utc)
            if expires <= datetime.datetime.now(datetime.timezone.utc):
                return False
        return True
    finally:
        if owns_session:
            s.close()


# -- command authorisation -------------------------------------------------


#: Minimum role required to run each CLI command.  This is the single source of
#: truth shared by the CLI dispatcher (:mod:`sentinelsx.cli.main`) and the web
#: console (:mod:`sentinelsx.web.auth`).  Commands absent from the mapping are
#: unrestricted (plugins may register their own).
COMMAND_MIN_ROLE: dict[str, str] = {
    "auth": "viewer",
    "recon": "operator",
    "scan": "operator",
    "webapp": "operator",
    "exploit": "operator",
    "payload": "operator",
    "handler": "operator",
    "password": "viewer",
    "transform": "viewer",
    "defensive": "operator",
    "report": "viewer",
    "findings": "viewer",
    "runs": "viewer",
    "workflow": "operator",
    "schedule": "operator",
    "targets": "operator",
    "notify": "operator",
    "diff": "viewer",
    "ci": "operator",
    "config": "viewer",
    "scope": "operator",
    "admin": "admin",
    "web": "operator",
    "plugins": "viewer",
    "topology": "viewer",
    "repl": "operator",
}


def can_run_command(role: str, command: str) -> bool:
    """True when *role* is allowed to run *command*.

    Admins satisfy every role; operators satisfy ``operator`` and ``viewer``;
    viewers only satisfy ``viewer``.
    """
    required = COMMAND_MIN_ROLE.get(command)
    if required is None:
        return True
    return ROLE_LEVEL.get(role, 0) >= ROLE_LEVEL[required]


# -- JWT signing secret ----------------------------------------------------


def resolve_jwt_secret(vault_password: str | None = None) -> str:
    """Return the JWT signing secret (vault-provisioned or local fallback).

    When a vault master password is supplied the secret comes from the vault
    (``jwt_secret``, generated on first use); otherwise a local development
    key ``config/jwt.key`` is generated once so sessions survive restarts.
    """
    from .config import Vault
    from .crypto import generate_secret

    if vault_password:
        vault_file = data_path("config", "vault.enc")
        if vault_file.exists():
            vault = Vault(vault_file)
            if vault.unlock(vault_password):
                secret = vault.get("jwt_secret")
                if secret is None:
                    secret = generate_secret().hex()
                    vault.set("jwt_secret", secret)
                return str(secret)
            # A supplied but unusable master password must not silently fall
            # back to a different signing key.
            raise ValueError(
                "cannot unlock the vault: "
                + (vault.last_error or "wrong master password")
            )

    key_file = data_path("config", "jwt.key")
    if key_file.exists():
        return key_file.read_text(encoding="utf-8").strip()
    secret = generate_secret().hex()
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.write_text(secret, encoding="utf-8")
    restrict_permissions(key_file)
    return secret


# -- local CLI session -----------------------------------------------------


#: File (under the runtime config dir) holding the local CLI login session.
CLI_SESSION_FILE = "cli_session.json"


def cli_session_path():
    """Return the path of the stored CLI session file."""
    return data_path("config", CLI_SESSION_FILE)


def save_cli_session(
    token: str,
    username: str,
    role: str,
    expires_at: datetime.datetime,
):
    """Persist the local CLI session (owner-only permissions)."""
    path = cli_session_path()
    payload = {
        "token": token,
        "username": username,
        "role": role,
        "expires_at": expires_at.isoformat(),
    }
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    restrict_permissions(path)
    return path


def load_cli_session() -> User | None:
    """Return the user behind the stored CLI session, or ``None``.

    The session token is re-verified (signature, expiry, revocation) and the
    account is reloaded so deactivations and role changes take effect on the
    next command.  On success the user is installed as the context user.
    """
    path = cli_session_path()
    if not path.exists():
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
        token = str(payload.get("token") or "")
    except (OSError, ValueError):
        return None
    if not token:
        return None
    try:
        claims = verify_token(token, resolve_jwt_secret())
        user_id = int(str(claims.get("sub", "0")))
    except (jwt.PyJWTError, TypeError, ValueError):
        return None
    if database.SessionLocal is None:
        # A fresh CLI process starts without a database handle.  The session
        # file is proof that this user logged in, so open the application
        # database to re-check the account and its revocation state.  Returning
        # ``None`` here would silently skip the role check in
        # :func:`sentinelsx.cli.main._enforce_roles`.
        try:
            database.init_db()
        except Exception:  # noqa: BLE001 - an unusable DB must not grant access
            return None
    s = get_session()
    try:
        user = s.query(User).filter_by(id=user_id).first()
    finally:
        s.close()
    if user is None or not user.is_active:
        return None
    if not session_is_active(token):
        return None
    set_current_user(user)
    return user


def clear_cli_session() -> bool:
    """Revoke and delete the stored CLI session.

    Returns ``True`` when a session file existed and was removed.
    """
    path = cli_session_path()
    removed = False
    if path.exists():
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            token = str(payload.get("token") or "")
            if token:
                if database.SessionLocal is None:
                    try:
                        database.init_db()
                    except Exception:  # noqa: BLE001 - still delete the file
                        pass
                if database.SessionLocal is not None:
                    revoke_session(token)
        except (OSError, ValueError):
            pass
        try:
            path.unlink()
            removed = True
        except OSError:
            pass
    set_current_user(None)
    return removed


def cli_login(username: str, password: str) -> User:
    """Authenticate *username* and persist a local CLI session.

    Raises:
        PermissionError: If the credentials are wrong.
    """
    if database.SessionLocal is None:
        database.init_db()
    user = authenticate(username, password)
    if user is None:
        raise PermissionError("invalid credentials")
    secret = resolve_jwt_secret()
    token = generate_token(int(user.id), str(user.role), secret)
    expires_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
        hours=TOKEN_EXPIRY_HOURS
    )
    record_session(int(user.id), token, expires_at)
    save_cli_session(token, str(user.username), str(user.role), expires_at)
    set_current_user(user)
    return user


def cli_logout() -> bool:
    """Clear the local CLI session (see :func:`clear_cli_session`)."""
    return clear_cli_session()
