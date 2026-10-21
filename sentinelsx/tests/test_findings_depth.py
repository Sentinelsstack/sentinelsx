"""Tests for finding detail/history, bulk triage and export endpoints."""

from __future__ import annotations

import csv
import io
import json
import uuid

import pytest

from sentinelsx.cli.commands import findings_cmd
from sentinelsx.core import findings as F
from sentinelsx.core.auth import create_user
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.web import jobs as jobs_module
from sentinelsx.web.auth import AuthConfig
from sentinelsx.web.server import create_app

JWT_SECRET = "test-secret-at-least-32-bytes-long-abc"


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'web-depth.db').as_posix()}"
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
    """Keep triage history assertions on a private audit chain."""
    import sentinelsx.core.audit as audit_mod

    monkeypatch.setenv("SENTINELSX_DATA_DIR", str(tmp_path / "audit-depth"))
    audit_mod._logger = None
    yield
    audit_mod._logger = None


def _target() -> str:
    return f"depth-{uuid.uuid4().hex[:8]}.local"


def _persist(target: str, **kwargs) -> F.Finding:
    finding = F.Finding(
        module=kwargs.pop("module", "webapp"),
        category=kwargs.pop("category", "web-vuln"),
        title=kwargs.pop("title", "depth test finding"),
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


def _status(finding_id: str) -> str:
    stored = F.get_finding(finding_id)
    assert stored is not None
    return stored.status


def _tags(finding_id: str) -> list[str]:
    stored = F.get_finding(finding_id)
    assert stored is not None
    return list(stored.tags or [])


# -- history ------------------------------------------------------------------


def test_history_api_records_each_transition(isolated_audit, client) -> None:
    finding = _persist(_target())
    url = f"/api/v1/findings/{finding.id}/triage"
    assert client.post(url, json={"status": "triaged"}).status_code == 200
    assert client.post(url, json={"status": "confirmed"}).status_code == 200

    payload = client.get(f"/api/v1/findings/{finding.id}/history").get_json()
    assert payload["count"] == 2
    details = [event["details"] for event in payload["events"]]
    assert details[0] == "status triaged->confirmed"  # newest first
    assert details[1] == "status new->triaged"
    assert {event["user"] for event in payload["events"]} == {"web"}


def test_history_api_unknown_finding_is_404(client) -> None:
    assert client.get("/api/v1/findings/nope/history").status_code == 404


def test_history_api_rejects_a_bad_limit(client) -> None:
    finding = _persist(_target())
    response = client.get(f"/api/v1/findings/{finding.id}/history?limit=abc")
    assert response.status_code == 400


# -- detail page --------------------------------------------------------------


def test_detail_page_shows_evidence_and_escapes_it(isolated_audit, client) -> None:
    finding = _persist(
        _target(),
        title="stored xss",
        evidence="<script>alert(1)</script>",
        remediation="encode the output",
        references=["https://owasp.org/xss"],
        tags=["xss"],
    )
    page = client.get(f"/findings/{finding.id}")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "stored xss" in text
    assert "encode the output" in text
    assert "https://owasp.org/xss" in text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in text
    assert "<script>alert(1)</script>" not in text
    assert "No triage changes recorded" in text

    client.post(
        f"/api/v1/findings/{finding.id}/triage", json={"status": "confirmed"}
    )
    text = client.get(f"/findings/{finding.id}").get_data(as_text=True)
    assert "status new-&gt;confirmed" in text or "status new->confirmed" in text
    assert "Triage history" in text


def test_detail_page_unknown_finding_is_404(client) -> None:
    page = client.get("/findings/does-not-exist")
    assert page.status_code == 404
    assert "Not found" in page.get_data(as_text=True)


def test_findings_page_links_detail_and_exports(client) -> None:
    target = _target()
    finding = _persist(target, title="linked row")
    text = client.get(f"/findings?target={target}").get_data(as_text=True)
    assert f"/findings/{finding.id}" in text
    assert "format=csv" in text
    assert "format=sarif" in text


# -- bulk triage --------------------------------------------------------------


def test_bulk_triage_applies_and_reports_partial_errors(isolated_audit, client) -> None:
    first = _persist(_target(), title="bulk one")
    second = _persist(_target(), title="bulk two")
    response = client.post(
        "/api/v1/findings/triage",
        json={"ids": [first.id, second.id], "status": "triaged", "add_tags": ["bulk"]},
    )
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["requested"] == 2
    assert payload["updated"] == 2
    assert payload["errors"] == []
    assert _status(first.id) == "triaged"
    assert _tags(second.id) == ["bulk"]

    partial = client.post(
        "/api/v1/findings/triage",
        json={"ids": [first.id, "missing-id"], "status": "confirmed"},
    )
    assert partial.status_code == 200
    body = partial.get_json()
    assert body["updated"] == 1
    assert any("no such finding" in item for item in body["errors"])


def test_bulk_triage_validation(client) -> None:
    assert client.post("/api/v1/findings/triage", json={}).status_code == 400
    empty = client.post("/api/v1/findings/triage", json={"ids": [], "status": "triaged"})
    assert empty.status_code == 400
    unknown_status = client.post(
        "/api/v1/findings/triage", json={"ids": ["x"], "status": "exploded"}
    )
    assert unknown_status.status_code == 400
    nothing = client.post("/api/v1/findings/triage", json={"ids": ["x"]})
    assert nothing.status_code == 400
    too_many = client.post(
        "/api/v1/findings/triage",
        json={"ids": [f"id-{index}" for index in range(501)], "status": "triaged"},
    )
    assert too_many.status_code == 400


def test_bulk_triage_unknown_ids_is_409(client) -> None:
    response = client.post(
        "/api/v1/findings/triage", json={"ids": ["missing"], "status": "triaged"}
    )
    assert response.status_code == 409


def test_bulk_triage_role_and_csrf(auth_client) -> None:
    finding = _persist(_target(), title="bulk roles")
    url = "/api/v1/findings/triage"
    body = {"ids": [finding.id], "status": "triaged"}

    _login(auth_client, "vince", "viewerpw")
    denied = auth_client.post(
        url, json=body, headers={"X-SX-CSRF": _csrf(auth_client)}
    )
    assert denied.status_code == 403
    assert _status(finding.id) == "new"

    _login(auth_client, "alice", "adminpw")
    assert auth_client.post(url, json=body).status_code == 403  # no CSRF
    allowed = auth_client.post(
        url, json=body, headers={"X-SX-CSRF": _csrf(auth_client)}
    )
    assert allowed.status_code == 200
    assert _status(finding.id) == "triaged"


# -- export endpoint ----------------------------------------------------------


def test_export_csv_has_stable_columns_and_rows(client) -> None:
    target = _target()
    _persist(target, title="csv one", severity="low", tags=["a", "b"])
    _persist(target, title="csv two", severity="critical")

    response = client.get(f"/api/v1/findings/export?format=csv&target={target}")
    assert response.status_code == 200
    assert response.mimetype == "text/csv"
    disposition = response.headers["Content-Disposition"]
    assert disposition.startswith("attachment;")
    assert disposition.endswith('.csv"')

    rows = list(csv.DictReader(io.StringIO(response.get_data(as_text=True))))
    assert len(rows) == 2
    assert set(rows[0]) == set(F.EXPORT_COLUMNS)
    by_title = {row["title"]: row for row in rows}
    assert by_title["csv one"]["tags"] == "a;b"
    assert by_title["csv two"]["severity"] == "critical"


def test_export_jsonl_and_triage_filter(client) -> None:
    target = _target()
    keep = _persist(target, title="kept")
    drop = _persist(target, title="dismissed")
    F.apply_triage([drop.id], status="false_positive")

    response = client.get(
        f"/api/v1/findings/export?format=jsonl&target={target}&include_triaged=0"
    )
    assert response.status_code == 200
    lines = [line for line in response.get_data(as_text=True).splitlines() if line]
    assert len(lines) == 1
    assert json.loads(lines[0])["id"] == keep.id

    everything = client.get(f"/api/v1/findings/export?format=jsonl&target={target}")
    lines = [line for line in everything.get_data(as_text=True).splitlines() if line]
    assert len(lines) == 2


def test_export_sarif_is_valid_and_covers_results(client) -> None:
    target = _target()
    _persist(target, title="sarif rule", severity="high")
    response = client.get(f"/api/v1/findings/export?format=sarif&target={target}")
    assert response.status_code == 200
    assert response.mimetype == "application/sarif+json"
    payload = json.loads(response.get_data(as_text=True))
    assert payload["version"] == "2.1.0"
    assert len(payload["runs"]) == 1
    assert len(payload["runs"][0]["results"]) == 1


def test_export_rejects_a_bad_format_and_limit(client) -> None:
    bad_format = client.get("/api/v1/findings/export?format=xml")
    assert bad_format.status_code == 400
    assert "unknown format" in bad_format.get_json()["error"]
    bad_limit = client.get("/api/v1/findings/export?format=csv&limit=abc")
    assert bad_limit.status_code == 400


def test_cli_export_sarif(tmp_path) -> None:
    target = _target()
    _persist(target, title="cli sarif", severity="medium")
    out = tmp_path / "findings.sarif"
    args = type(
        "Args",
        (),
        dict(
            module=None,
            severity=None,
            target=target,
            category=None,
            limit=100,
            status=None,
            confidence=None,
            tag=None,
            export=str(out),
            format="sarif",
            json=False,
            summary=False,
            id=None,
            all=False,
            set_status=None,
            add_tag=[],
            remove_tag=[],
            assign=None,
            unassign=False,
        ),
    )()
    assert findings_cmd.run(args) == 0
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    assert len(payload["runs"][0]["results"]) == 1
