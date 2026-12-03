"""End-to-end tests for the web GUI auth layer (JWT/RBAC/CSRF)."""

from __future__ import annotations

import pytest

from sentinelsx.core.auth import create_user
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.web.auth import AuthConfig, command_allowed
from sentinelsx.web.server import create_app

JWT_SECRET = "test-signing-secret"


@pytest.fixture()
def auth_app(flask_db):
    """Flask app + test client with auth enabled and two users provisioned."""
    create_user("alice", "adminpw", role="admin")
    create_user("vince", "viewerpw", role="viewer")
    app = create_app(auth=AuthConfig(jwt_secret=JWT_SECRET))
    return app.test_client()


@pytest.fixture()
def flask_db(tmp_path):
    """File-backed sqlite engine so login/users live in an isolated DB."""
    url = f"sqlite:///{(tmp_path / 'web-auth.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


def _csrf(client) -> str:
    cookie = client.get_cookie("sx_csrf")
    assert cookie is not None
    return cookie.value


def _login(client, username: str, password: str):
    return client.post(
        "/api/login", json={"username": username, "password": password}
    )


def _session_cookie_is_httponly(login_res) -> bool:
    return any(
        "sx_session=" in part and "HttpOnly" in part
        for part in login_res.headers.getlist("Set-Cookie")
    )


# -- gate behaviour ---------------------------------------------------------------


def test_requires_login_for_apis(auth_app) -> None:
    res = auth_app.get("/api/jobs")
    assert res.status_code == 401
    assert res.get_json()["error"]


def test_login_page_served_to_browsers(auth_app) -> None:
    res = auth_app.get("/")
    assert res.status_code == 200
    assert b"Sign in" in res.data


def test_login_rejects_bad_credentials(auth_app) -> None:
    res = _login(auth_app, "alice", "wrong")
    assert res.status_code == 401


def test_login_and_access(auth_app) -> None:
    res = _login(auth_app, "alice", "adminpw")
    assert res.status_code == 200
    body = res.get_json()
    assert body["role"] == "admin"
    # cookies: HttpOnly JWT + readable CSRF
    assert _session_cookie_is_httponly(res)
    assert auth_app.get_cookie("sx_csrf") is not None
    # authenticated access now works
    assert auth_app.get("/api/jobs").status_code == 200


def test_tampered_session_rejected(auth_app) -> None:
    auth_app.set_cookie("sx_session", "not.a.jwt", domain="localhost")
    assert auth_app.get("/api/jobs").status_code == 401


def test_logout_clears_session(auth_app) -> None:
    assert _login(auth_app, "alice", "adminpw").status_code == 200
    res = auth_app.post(
        "/api/logout", headers={"X-SX-CSRF": _csrf(auth_app)}
    )
    assert res.status_code == 200
    assert auth_app.get("/api/jobs").status_code == 401


# -- CSRF --------------------------------------------------------------------------


def test_mutation_without_csrf_rejected(auth_app) -> None:
    _login(auth_app, "alice", "adminpw")
    res = auth_app.post(
        "/api/jobs", json={"command": "transform", "options": {"list": True}}
    )
    assert res.status_code == 403
    assert "CSRF" in res.get_json()["error"]


def test_mutation_with_csrf_ok(auth_app) -> None:
    _login(auth_app, "alice", "adminpw")
    res = auth_app.post(
        "/api/jobs",
        json={"command": "transform", "options": {"list": True}},
        headers={"X-SX-CSRF": _csrf(auth_app)},
    )
    assert res.status_code == 202  # job accepted


# -- RBAC --------------------------------------------------------------------------


def test_viewer_cannot_run_scans(auth_app) -> None:
    _login(auth_app, "vince", "viewerpw")
    res = auth_app.post(
        "/api/run",
        json={"command": "scan", "options": {"target": "127.0.0.1"}},
        headers={"X-SX-CSRF": _csrf(auth_app)},
    )
    assert res.status_code == 403


def test_viewer_can_run_safe_commands(auth_app) -> None:
    _login(auth_app, "vince", "viewerpw")
    res = auth_app.post(
        "/api/run",
        json={"command": "transform", "options": {"list": True}},
        headers={"X-SX-CSRF": _csrf(auth_app)},
    )
    assert res.status_code == 200
    assert res.get_json()["exit_code"] == 0


def test_viewer_blocked_on_interactive_endpoints(auth_app) -> None:
    _login(auth_app, "vince", "viewerpw")
    res = auth_app.post(
        "/api/listener", json={}, headers={"X-SX-CSRF": _csrf(auth_app)}
    )
    assert res.status_code == 403
    res = auth_app.post(
        "/api/jobs/no-such-job/cancel", headers={"X-SX-CSRF": _csrf(auth_app)}
    )
    assert res.status_code in (403,)  # denied before the 404 lookup


def test_viewer_can_read_but_not_filter_forms(auth_app) -> None:
    _login(auth_app, "vince", "viewerpw")
    res = auth_app.get("/")
    assert res.status_code == 200
    assert b"panel-scan" not in res.data  # scan form hidden for viewers


def test_command_allowed_matrix() -> None:
    assert command_allowed("viewer", "password")
    assert command_allowed("viewer", "transform")
    assert not command_allowed("viewer", "scan")
    assert not command_allowed("viewer", "exploit")
    assert command_allowed("operator", "scan")
    assert command_allowed("admin", "handler") is True


# -- bootstrap ---------------------------------------------------------------------


def test_admin_bootstrap(flask_db) -> None:
    """No users + admin_password -> the account is created and logs in."""
    app = create_app(auth=AuthConfig(jwt_secret=JWT_SECRET, admin_password="firstpw"))
    client = app.test_client()
    assert _login(client, "admin", "firstpw").status_code == 200


# -- throttle ---------------------------------------------------------------------


def test_login_throttle_exhausts_budget(auth_app) -> None:
    """Five failed logins from the same client+user lock out the sixth."""
    for _ in range(5):
        _login(auth_app, "alice", "wrong")
    res = _login(auth_app, "alice", "wrong")
    assert res.status_code == 429
    assert "too many" in res.get_json()["error"]


def test_login_throttle_cleared_by_success(auth_app) -> None:
    """After a successful login the throttle key is reset."""
    for _ in range(4):
        _login(auth_app, "alice", "wrong")
    res = _login(auth_app, "alice", "adminpw")
    assert res.status_code == 200
    # next failure should still work (budget restored)
    res = _login(auth_app, "alice", "wrong")
    assert res.status_code in (401,)  # wrong password, not throttled


def test_login_throttle_blocks_username_spraying(auth_app, monkeypatch) -> None:
    """The per-IP budget stops trying many usernames from one client."""
    monkeypatch.setattr("sentinelsx.web.auth.LOGIN_MAX_IP_ATTEMPTS", 3)
    for name in ("u1", "u2", "u3"):
        assert _login(auth_app, name, "wrong").status_code == 401
    assert _login(auth_app, "u4", "wrong").status_code == 429


def test_logout_cookies_cleared_session_revoked(auth_app) -> None:
    """After logout the token cannot be reused for a new session."""
    login_res = _login(auth_app, "alice", "adminpw")
    assert login_res.status_code == 200

    res = auth_app.post("/api/logout", headers={"X-SX-CSRF": _csrf(auth_app)})
    assert res.status_code == 200
    # The JWT cookie is removed, so a request without a cookie is rejected.
    assert auth_app.get("/api/jobs").status_code == 401
    # Re-using the old token cookie directly should also be rejected (session
    # revoked).
    old_token = login_res.headers.get("Set-Cookie", "").split(";")[0].split("=", 1)[-1]
    auth_app.set_cookie("sx_session", old_token)
    # The guard checks session_is_active() which returns revoked=False
    assert auth_app.get("/api/jobs").status_code == 401, (
        "revoked token must not authenticate"
    )


def test_secure_cookies_when_configured() -> None:
    """AuthConfig.secure_cookies=True adds Secure flag to both cookies."""
    from sentinelsx.core.database import dispose_engine, init_db

    tmp = __import__("tempfile").mkdtemp()
    url = f"sqlite:///{tmp.replace(chr(92), '/')}/secure-cookie.db"
    init_db(url)
    try:
        create_user("test", "pw", role="admin")
        app = create_app(
            auth=AuthConfig(jwt_secret=JWT_SECRET, secure_cookies=True)
        )
        client = app.test_client()
        login_res = client.post(
            "/api/login", json={"username": "test", "password": "pw"}
        )
        assert login_res.status_code == 200
        set_cookie = login_res.headers.get("Set-Cookie", "")
        assert "Secure" in set_cookie, "cookie must be flagged Secure"
    finally:
        dispose_engine()
