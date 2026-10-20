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
from collections.abc import Callable
from typing import Any

import bcrypt
import jwt

from .database import Session, User, get_session
from .utils import VALID_ROLES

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
