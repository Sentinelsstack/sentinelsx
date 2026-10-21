"""Tests for the web findings browser and the audited triage API."""

from __future__ import annotations

import pytest

from sentinelsx.core import audit
from sentinelsx.core import findings as F
from sentinelsx.core.auth import create_user
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.web import jobs as jobs_module
from sentinelsx.web.auth import AuthConfig
from sentinelsx.web.server import create_app

JWT_SECRET = "test-secret-at-least-32-bytes-long-abc"


@pytest.fixture()
def db_url(tmp_path):
    """Isolated file-backed database for one test."""
    url = f"sqlite:///{(tmp_path / 'web-triage.db').as_posix()}"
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


@pytest.fixture()
def isolated_audit(tmp_path, monkeypatch):
    """Point the audit log at a private data dir so chain checks are local."""
    import sentinelsx.core.audit as audit_mod

    monkeypatch.setenv("SENTINELSX_DATA_DIR", str(tmp_path / "audit-data"))
    audit_mod._logger = None
    yield
    audit_mod._logger = None


def _persist(target: str, **kwargs) -> F.Finding:
    finding = F.Finding(
        module=kwargs.pop("module", "webapp"),
        category=kwargs.pop("category", "web-vuln"),
        title=kwargs.pop("title", "triage test finding"),
        severity=kwargs.pop("severity", "high"),
        target=target,
        **kwargs,
    )
    assert F.save_findings([finding]) == 1
    return finding


def _login(client, username: str, password: str):
    response = client.post(
        "/api/login", json={"username": username, "password": password}
    )
    assert response.status_code == 200
    return response


def _csrf(client) -> str:
    cookie = client.get_cookie("sx_csrf")
    assert cookie is not None
    return cookie.value


# -- triage API ---------------------------------------------------------------


def test_triage_api_updates_status_and_audits(isolated_audit, client) -> None:
    target = "triage-api.local"
    finding = _persist(target, title="audit me")

    response = client.post(
        f"/api/v1/findings/{finding.id}/triage", json={"status": "confirmed"}
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["updated"] == 1
    assert payload["finding"]["status"] == "confirmed"
    stored = F.get_finding(finding.id)
    assert stored is not None
    assert stored.status == "confirmed"

    ok, message, count = audit.verify_log()
    assert ok, message
    assert count == 1  # a fresh chain holding exactly the triage event
    entries = audit.get_audit_logger().read_entries()
    triage_events = [e for e in entries if e.get("action") == "findings.triage"]
    assert triage_events, "triage must be written to the audit log"
    last = triage_events[-1]
    assert finding.id in last["details"]
    assert "status new->confirmed" in last["details"]
    assert last["user"] == "web"


def test_triage_api_illegal_transition_is_409(client) -> None:
    finding = _persist("triage-api.local", title="no way back")
    assert (
        client.post(
            f"/api/v1/findings/{finding.id}/triage", json={"status": "confirmed"}
        ).status_code
        == 200
    )
    response = client.post(
        f"/api/v1/findings/{finding.id}/triage", json={"status": "new"}
    )
    assert response.status_code == 409
    assert "cannot move" in response.get_json()["error"]


def test_triage_api_unknown_status_is_400(client) -> None:
    finding = _persist("triage-api.local")
    response = client.post(
        f"/api/v1/findings/{finding.id}/triage", json={"status": "exploded"}
    )
    assert response.status_code == 400
    assert "unknown status" in response.get_json()["error"]


def test_triage_api_unknown_finding_is_404(client) -> None:
    response = client.post(
        "/api/v1/findings/does-not-exist/triage", json={"status": "confirmed"}
    )
    assert response.status_code == 404


def test_triage_api_empty_payload_is_400(client) -> None:
    finding = _persist("triage-api.local")
    response = client.post(f"/api/v1/findings/{finding.id}/triage", json={})
    assert response.status_code == 400
    assert "nothing to change" in response.get_json()["error"]


def test_triage_api_tags_and_assignee(client) -> None:
    finding = _persist("triage-api.local", tags=["keep"])
    response = client.post(
        f"/api/v1/findings/{finding.id}/triage",
        json={"add_tags": ["owasp", "keep"], "remove_tags": ["keep"], "assignee": "sam"},
    )
    assert response.status_code == 200
    payload = response.get_json()["finding"]
    assert payload["tags"] == ["owasp"]
    assert payload["assignee"] == "sam"

    response = client.post(
        f"/api/v1/findings/{finding.id}/triage", json={"clear_assignee": True}
    )
    assert response.status_code == 200
    assert response.get_json()["finding"]["assignee"] is None


def test_triage_api_bad_tag_type_is_400(client) -> None:
    finding = _persist("triage-api.local")
    response = client.post(
        f"/api/v1/findings/{finding.id}/triage", json={"add_tags": "owasp"}
    )
    assert response.status_code == 400
    assert "add_tags" in response.get_json()["error"]


# -- triage API role/CSRF (auth enabled) --------------------------------------


def test_viewer_cannot_triage(auth_client) -> None:
    finding = _persist("triage-api.local")
    _login(auth_client, "vince", "viewerpw")
    response = auth_client.post(
        f"/api/v1/findings/{finding.id}/triage",
        json={"status": "confirmed"},
        headers={"X-SX-CSRF": _csrf(auth_client)},
    )
    assert response.status_code == 403
    assert "operator" in response.get_json()["error"]
    stored = F.get_finding(finding.id)
    assert stored is not None
    assert stored.status == "new"


def test_admin_triage_needs_csrf(auth_client) -> None:
    finding = _persist("triage-api.local")
    _login(auth_client, "alice", "adminpw")
    url = f"/api/v1/findings/{finding.id}/triage"
    assert auth_client.post(url, json={"status": "confirmed"}).status_code == 403
    response = auth_client.post(
        url,
        json={"status": "confirmed"},
        headers={"X-SX-CSRF": _csrf(auth_client)},
    )
    assert response.status_code == 200
    assert response.get_json()["finding"]["status"] == "confirmed"


# -- findings browser page ----------------------------------------------------


def test_findings_page_lists_and_filters(client) -> None:
    target = "page-filter.local"
    _persist(target, title="loud issue", severity="critical")
    _persist(target, title="quiet issue", severity="low")

    page = client.get(f"/findings?target={target}")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "loud issue" in text and "quiet issue" in text
    assert "2 finding(s) match" in text

    page = client.get(f"/findings?target={target}&severity=critical")
    text = page.get_data(as_text=True)
    assert "loud issue" in text
    assert "quiet issue" not in text
    assert "1 finding(s) match" in text


def test_findings_page_paginates_newest_first(client) -> None:
    target = "page-paging.local"
    for index in range(3):
        _persist(target, title=f"page item {index}")

    first = client.get(f"/findings?target={target}&limit=1")
    text = first.get_data(as_text=True)
    assert "page item 2" in text  # newest
    assert "page item 0" not in text
    assert "older &rarr;" in text and "&larr; newer" not in text

    middle = client.get(f"/findings?target={target}&limit=1&offset=1")
    text = middle.get_data(as_text=True)
    assert "page item 1" in text
    assert "&larr; newer" in text and "older &rarr;" in text

    last = client.get(f"/findings?target={target}&limit=1&offset=2")
    text = last.get_data(as_text=True)
    assert "page item 0" in text
    assert "older &rarr;" not in text


def test_viewer_sees_read_only_findings(auth_client) -> None:
    _persist("page-role.local", title="viewer sees this")
    _login(auth_client, "vince", "viewerpw")
    text = auth_client.get("/findings?target=page-role.local").get_data(as_text=True)
    assert "viewer sees this" in text
    assert "triage-apply" not in text
    assert "Read-only" in text


def test_operator_gets_triage_controls(auth_client) -> None:
    _persist("page-role.local", title="operator can triage")
    _login(auth_client, "alice", "adminpw")
    text = auth_client.get("/findings?target=page-role.local").get_data(as_text=True)
    assert "triage-apply" in text
    assert "Read-only" not in text


def test_findings_page_requires_login(auth_client) -> None:
    page = auth_client.get("/findings")
    assert page.status_code == 200
    assert "Sign in" in page.get_data(as_text=True)
