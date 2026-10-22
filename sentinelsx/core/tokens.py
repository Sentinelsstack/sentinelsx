"""Scoped API tokens for headless clients (CI, dashboards, scripts).

A token is a high-entropy random string (``sx_...``) shown exactly once at
creation.  Only its SHA-256 digest is stored, so a database leak does not
yield usable credentials.  Tokens belong to a user and inherit that user's
role; the web guard re-checks the account, expiry and revocation on every
request.  Token creation/revocation is audited by the admin CLI - the token
itself never reaches the audit log.
"""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from . import database
from .database import ApiToken, User

#: Plaintext prefix, so leaked strings are easy to spot in logs/repos.
TOKEN_PREFIX = "sx_"


def hash_token(raw: str) -> str:
    """Return the SHA-256 hex digest stored for *raw*."""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.isoformat()


def _as_dict(token: ApiToken) -> dict[str, Any]:
    user = getattr(token, "user", None)
    return {
        "id": int(token.id),
        "username": getattr(user, "username", None),
        "name": token.name,
        "created_at": _iso(token.created_at),
        "expires_at": _iso(token.expires_at),
        "last_used_at": _iso(token.last_used_at),
        "revoked_at": _iso(token.revoked_at),
        "revoked": token.revoked_at is not None,
    }


def create_token(
    username: str,
    name: str = "",
    days: int | None = 30,
) -> tuple[str, ApiToken]:
    """Create a token for *username*; returns ``(plaintext, row)``.

    ``days`` of 0 or ``None`` creates a token that does not expire.  Only the
    digest is persisted; the plaintext is the caller's to show once.
    """
    username = (username or "").strip()
    if not username:
        raise ValueError("username must not be empty")
    if days is not None and days < 0:
        raise ValueError("days must be >= 0")
    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        user = session.query(User).filter_by(username=username).first()
        if user is None:
            raise ValueError(f"no such user: {username}")
        if not user.is_active:
            raise ValueError(f"user '{username}' is inactive")
        raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
        token = ApiToken(
            user_id=user.id,
            name=(name or "").strip()[:64],
            token_hash=hash_token(raw),
            expires_at=(
                datetime.now(timezone.utc) + timedelta(days=days) if days else None
            ),
        )
        session.add(token)
        session.commit()
        session.refresh(token)
        return raw, token
    finally:
        session.close()


def resolve_token(raw: str) -> tuple[User, ApiToken] | None:
    """Return ``(user, token)`` for a valid credential, else ``None``."""
    raw = (raw or "").strip()
    if not raw:
        return None
    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        token = (
            session.query(ApiToken).filter_by(token_hash=hash_token(raw)).first()
        )
        if token is None or token.revoked_at is not None:
            return None
        expires = token.expires_at
        if expires is not None:
            if expires.tzinfo is None:
                expires = expires.replace(tzinfo=timezone.utc)
            if expires <= datetime.now(timezone.utc):
                return None
        user = session.get(User, token.user_id)
        if user is None or not user.is_active:
            return None
        return user, token
    finally:
        session.close()


def touch_token(token_id: int, min_interval: int = 60) -> None:
    """Record last use, at most once per *min_interval* seconds (best effort)."""
    if database.SessionLocal is None:
        return
    try:
        session = database.get_session()
        try:
            token = session.get(ApiToken, token_id)
            if token is None:
                return
            now = datetime.now(timezone.utc)
            last = token.last_used_at
            if last is not None:
                if last.tzinfo is None:
                    last = last.replace(tzinfo=timezone.utc)
                if (now - last).total_seconds() < min_interval:
                    return
            token.last_used_at = now
            session.commit()
        finally:
            session.close()
    except Exception:  # noqa: BLE001 - usage tracking must never break a request
        return


def list_tokens(username: str | None = None) -> list[dict[str, Any]]:
    """Describe tokens (never the digest or plaintext), newest first."""
    from sqlalchemy.orm import joinedload

    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        query = session.query(ApiToken).options(joinedload(ApiToken.user))
        if username:
            query = query.join(User).filter(User.username == username.strip())
        rows = query.order_by(ApiToken.id.desc()).all()
        return [_as_dict(row) for row in rows]
    finally:
        session.close()


def revoke_token(token_id: int) -> bool:
    """Mark a token revoked (idempotent). Returns False for an unknown id."""
    if database.SessionLocal is None:
        database.init_db()
    session = database.get_session()
    try:
        token = session.get(ApiToken, token_id)
        if token is None:
            return False
        if token.revoked_at is None:
            token.revoked_at = datetime.now(timezone.utc)
            session.commit()
        return True
    finally:
        session.close()
