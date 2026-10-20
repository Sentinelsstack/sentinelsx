"""Unit tests for sentinelsx.core.auth (uses an in-memory database)."""

import datetime

import jwt
import pytest

from sentinelsx.core.auth import (
    authenticate,
    create_user,
    deactivate_user,
    generate_token,
    hash_password,
    record_session,
    require_role,
    set_current_user,
    validate_role,
    verify_password,
    verify_token,
)
from sentinelsx.core.database import Session, User, dispose_engine, get_session, init_db


@pytest.fixture(autouse=True)
def _db():
    init_db("sqlite:///:memory:")
    yield
    dispose_engine()


def test_hash_and_verify_password():
    hashed = hash_password("P@ssw0rd!")
    assert hashed != "P@ssw0rd!"
    assert verify_password("P@ssw0rd!", hashed)
    assert not verify_password("wrong", hashed)


def test_hash_password_rejects_empty():
    with pytest.raises(ValueError):
        hash_password("")


def test_validate_role():
    assert validate_role("Admin") == "admin"
    with pytest.raises(ValueError):
        validate_role("root")


def test_create_user_and_duplicate():
    user = create_user("alice", "secret", role="admin")
    assert user.role == "admin"
    assert user.password_hash != "secret"
    with pytest.raises(ValueError):
        create_user("alice", "other")


def test_authenticate_success_and_failure():
    create_user("bob", "hunter2", role="operator")
    assert authenticate("bob", "hunter2") is not None
    assert authenticate("bob", "wrong") is None
    assert authenticate("ghost", "hunter2") is None


def test_deactivate_user_blocks_auth():
    create_user("carol", "pw", role="viewer")
    assert deactivate_user("carol")
    assert authenticate("carol", "pw") is None
    assert not deactivate_user("nobody")


_SECRET = "x" * 32


def test_token_roundtrip():
    token = generate_token(1, "admin", _SECRET)
    payload = verify_token(token, _SECRET)
    assert payload["sub"] == "1"
    assert payload["role"] == "admin"


def test_token_wrong_secret_fails():
    token = generate_token(1, "admin", _SECRET)
    with pytest.raises(jwt.PyJWTError):
        verify_token(token, "y" * 32)


def test_record_session_stores_hashed_token():
    token = "live.jwt.token.value"
    expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
    record_session(1, token, expires)
    s = get_session()
    try:
        row = s.query(Session).filter_by(user_id=1).one()
    finally:
        s.close()
    import hashlib

    assert row.token != token
    assert row.token == hashlib.sha256(token.encode("utf-8")).hexdigest()


def test_require_role_enforces_hierarchy():
    admin = User(username="root", password_hash="x", role="admin")

    @require_role("viewer")
    def viewer_action():
        return "ok"

    @require_role("admin")
    def admin_action():
        return "ok"

    set_current_user(admin)
    assert viewer_action() == "ok"
    assert admin_action() == "ok"

    set_current_user(User(username="lowly", password_hash="x", role="viewer"))
    assert viewer_action() == "ok"
    with pytest.raises(PermissionError):
        admin_action()

    set_current_user(None)
    with pytest.raises(PermissionError):
        viewer_action()
