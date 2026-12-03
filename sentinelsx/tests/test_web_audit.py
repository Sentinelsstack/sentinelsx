"""Tests for the audit trail API and console page."""

from __future__ import annotations

import pytest

from sentinelsx.core.audit import get_audit_logger, log_event
from sentinelsx.core.auth import create_user
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.web import jobs as jobs_module
from sentinelsx.web.auth import AuthConfig
from sentinelsx.web.server import create_app

JWT_SECRET = "test-secret-at-least-32-bytes-long-abc"


@pytest.fixture()
def isolated_audit(tmp_path, monkeypatch):
    import sentinelsx.core.audit as audit_mod

    monkeypatch.setenv("SENTINELSX_DATA_DIR", str(tmp_path / "audit-web"))
    audit_mod._logger = None
    yield
    audit_mod._logger = None


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'audit-web.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


@pytest.fixture()
def client(db_url):
    jobs_module.reset_manager()
    return create_app().test_client()


@pytest.fixture()
def auth_client(db_url):
    create_user("alice", "adminpw", role="admin")
    create_user("vince", "viewerpw", role="viewer")
    jobs_module.reset_manager()
    return create_app(AuthConfig(jwt_secret=JWT_SECRET)).test_client()


def _login(client, username: str, password: str):
    response = client.post(
        "/api/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200


def test_audit_api_returns_events_and_verification(isolated_audit, client) -> None:
    log_event(user="alice", action="test.alpha", details="first")
    log_event(user="bob", action="test.beta", details="second")

    payload = client.get("/api/v1/audit").get_json()
    assert payload["verify"]["ok"] is True
    assert payload["verify"]["entries"] == 2
    assert payload["count"] == 2
    # newest first, whitelisted fields only
    assert payload["entries"][0]["action"] == "test.beta"
    assert payload["entries"][1]["action"] == "test.alpha"
    assert "hmac" not in payload["entries"][0]


def test_audit_api_filters(isolated_audit, client) -> None:
    log_event(user="alice", action="test.alpha", details="first")
    log_event(user="bob", action="test.beta", details="second")
    log_event(user="bob", action="test.beta", details="third")

    by_action = client.get("/api/v1/audit?action=test.beta").get_json()
    assert by_action["count"] == 2
    by_user = client.get("/api/v1/audit?user=alice").get_json()
    assert by_user["count"] == 1
    limited = client.get("/api/v1/audit?limit=1").get_json()
    assert len(limited["entries"]) == 1
    assert limited["count"] == 3
    assert client.get("/api/v1/audit?limit=abc").status_code == 400


def test_audit_page_renders_verification_and_entries(isolated_audit, client) -> None:
    log_event(user="alice", action="findings.triage", details="abc: status new->confirmed")
    page = client.get("/audit")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "Chain verified" in text
    assert "findings.triage" in text
    assert "status new-&gt;confirmed" in text

    filtered = client.get("/audit?action=nothing.here").get_data(as_text=True)
    assert "No audit events match" in filtered


def test_audit_is_operator_only(isolated_audit, auth_client) -> None:
    _login(auth_client, "vince", "viewerpw")
    assert auth_client.get("/api/v1/audit").status_code == 403
    denied = auth_client.get("/audit")
    assert denied.status_code == 403
    assert "operator privileges" in denied.get_data(as_text=True)

    _login(auth_client, "alice", "adminpw")
    allowed = auth_client.get("/api/v1/audit")
    assert allowed.status_code == 200
    assert any(
        entry["action"] == "auth.login.ok" for entry in allowed.get_json()["entries"]
    )
    page = auth_client.get("/audit")
    assert page.status_code == 200
    assert "auth.login.ok" in page.get_data(as_text=True)


def test_audit_view_survives_a_broken_chain(isolated_audit, client) -> None:
    log_event(user="alice", action="test.alpha", details="first")
    path = get_audit_logger().log_path
    path.write_text(path.read_text(encoding="utf-8") + '{"tampered": true}\n', encoding="utf-8")

    payload = client.get("/api/v1/audit").get_json()
    assert payload["verify"]["ok"] is False
    page = client.get("/audit")
    assert page.status_code == 200
    assert "Chain BROKEN" in page.get_data(as_text=True)


def test_audit_events_mirrored_to_database(isolated_audit, db_url) -> None:
    """Every log_event() is mirrored into the audit_log table (best effort)."""
    from sentinelsx.core.database import AuditLog, get_session

    alice = create_user("alice", "adminpw", role="admin")
    entry = log_event(
        user="alice", action="test.persist", details="mirrored", ip="10.1.2.3"
    )

    session = get_session()
    try:
        row = session.query(AuditLog).filter_by(action="test.persist").one()
        assert row.details == "mirrored"
        assert row.ip == "10.1.2.3"
        assert row.hmac == entry["hmac"]
        assert row.user_id == alice.id
    finally:
        session.close()


def test_audit_mirror_skips_when_db_uninitialised(isolated_audit) -> None:
    """Mirroring must not bootstrap the database (it would clobber test URLs)."""
    from sentinelsx.core import database

    dispose_engine()
    assert database.SessionLocal is None
    log_event(user="alice", action="test.no-db")
    assert database.SessionLocal is None
