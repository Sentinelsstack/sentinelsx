"""Tests for Batch 8: API tokens, triage notes and assignee filters."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest

from sentinelsx.cli.commands import admin_cmd
from sentinelsx.core import database
from sentinelsx.core import findings as F
from sentinelsx.core.audit import get_audit_logger
from sentinelsx.core.auth import create_user
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.core.tokens import (
    create_token,
    list_tokens,
    resolve_token,
    revoke_token,
)
from sentinelsx.web import jobs as jobs_module
from sentinelsx.web.auth import AuthConfig
from sentinelsx.web.server import create_app

JWT_SECRET = "test-secret-at-least-32-bytes-long-abc"


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'tokens.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


@pytest.fixture()
def isolated_audit(tmp_path, monkeypatch):
    import sentinelsx.core.audit as audit_mod

    monkeypatch.setenv("SENTINELSX_DATA_DIR", str(tmp_path / "audit-tokens"))
    audit_mod._logger = None
    yield
    audit_mod._logger = None


@pytest.fixture()
def auth_client(db_url):
    create_user("alice", "adminpw", role="admin")
    create_user("ophelia", "operatorpw", role="operator")
    create_user("vince", "viewerpw", role="viewer")
    jobs_module.reset_manager()
    return create_app(AuthConfig(jwt_secret=JWT_SECRET)).test_client()


def _persist(target: str, title: str = "token finding") -> F.Finding:
    finding = F.Finding(
        module="webapp",
        category="web-vuln",
        title=title,
        severity="high",
        target=target,
    )
    assert F.save_findings([finding]) == 1
    return finding


def _target() -> str:
    return f"tok-{uuid4().hex[:8]}.local"


def _bearer(raw: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {raw}"}


def _expire(token_id: int) -> None:
    with database.get_session() as session:
        session.query(database.ApiToken).filter_by(id=token_id).update(
            {"expires_at": datetime.now(timezone.utc) - timedelta(minutes=1)}
        )
        session.commit()


def _status(finding_id: str) -> str | None:
    stored = F.get_finding(finding_id)
    return stored.status if stored is not None else None


# -- core ------------------------------------------------------------------


def test_create_resolve_and_revoke(db_url) -> None:
    create_user("alice", "pw", role="admin")
    raw, row = create_token("alice", name="ci", days=7)

    assert raw.startswith("sx_")
    assert row.token_hash != raw
    assert len(row.token_hash) == 64
    assert resolve_token(raw) is not None
    resolved = resolve_token(raw)
    assert resolved is not None and resolved[0].username == "alice"
    assert resolve_token("sx_wrong") is None
    assert resolve_token("") is None

    listed = list_tokens()
    assert len(listed) == 1
    assert listed[0]["username"] == "alice"
    assert listed[0]["name"] == "ci"
    assert listed[0]["revoked"] is False
    assert "token" not in listed[0]
    assert "token_hash" not in listed[0]

    assert revoke_token(int(row.id)) is True
    assert revoke_token(9999) is False
    assert resolve_token(raw) is None
    assert list_tokens()[0]["revoked"] is True
    assert [token["id"] for token in list_tokens(username="alice")] == [
        int(row.id)
    ]
    assert list_tokens(username="nobody") == []


def test_expired_and_inactive_tokens_are_rejected(db_url) -> None:
    user = create_user("alice", "pw", role="admin")
    raw, row = create_token("alice")
    _expire(int(row.id))
    assert resolve_token(raw) is None

    raw2, _ = create_token("alice", name="second")
    with database.get_session() as session:
        session.query(database.User).filter_by(id=user.id).update(
            {"is_active": False}
        )
        session.commit()
    assert resolve_token(raw2) is None
    with pytest.raises(ValueError):
        create_token("alice")


def test_create_token_validation(db_url) -> None:
    with pytest.raises(ValueError):
        create_token("nobody")
    with pytest.raises(ValueError):
        create_token("")
    create_user("alice", "pw", role="admin")
    with pytest.raises(ValueError):
        create_token("alice", days=-1)


# -- CLI -------------------------------------------------------------------


def _create_args(**overrides) -> SimpleNamespace:
    values = {"username": "alice", "name": "ci", "days": 7, "json": True}
    values.update(overrides)
    return SimpleNamespace(**values)


def test_cli_create_list_and_revoke(isolated_audit, db_url, capsys) -> None:
    create_user("alice", "pw", role="operator")

    assert admin_cmd.create_token_cmd(_create_args()) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["token"].startswith("sx_")
    assert payload["username"] == "alice"
    token_id = payload["id"]

    assert (
        admin_cmd.list_tokens_cmd(SimpleNamespace(username=None, json=True)) == 0
    )
    listed = json.loads(capsys.readouterr().out)
    assert [row["id"] for row in listed] == [token_id]
    assert "token" not in listed[0]

    assert (
        admin_cmd.revoke_token_cmd(
            SimpleNamespace(token_id=token_id, json=True)
        )
        == 0
    )
    assert json.loads(capsys.readouterr().out)["revoked"] is True
    assert resolve_token(payload["token"]) is None

    entries = get_audit_logger().read_entries()
    actions = [entry["action"] for entry in entries]
    assert "auth.token.create" in actions
    assert "auth.token.revoke" in actions
    # the secret never reaches the audit chain
    assert all(
        payload["token"] not in str(entry.get("details", "")) for entry in entries
    )


def test_cli_token_errors(db_url, capsys) -> None:
    create_user("alice", "pw", role="operator")
    assert admin_cmd.create_token_cmd(_create_args(days=-1)) == 2
    assert "must be >= 0" in capsys.readouterr().out
    assert admin_cmd.create_token_cmd(_create_args(username="ghost")) == 1
    assert "no such user" in capsys.readouterr().out
    assert (
        admin_cmd.revoke_token_cmd(SimpleNamespace(token_id=404, json=True))
        == 1
    )
    assert "no API token" in capsys.readouterr().out


def test_parser_wires_token_commands() -> None:
    import argparse

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    admin_cmd.add_parser(subparsers)

    created = parser.parse_args(
        ["admin", "create-token", "--username", "ci", "--days", "0"]
    )
    assert created.func is admin_cmd.create_token_cmd
    assert created.days == 0 and created.name == ""

    listed = parser.parse_args(["admin", "list-tokens", "--json"])
    assert listed.func is admin_cmd.list_tokens_cmd

    revoked = parser.parse_args(["admin", "revoke-token", "--id", "3"])
    assert revoked.func is admin_cmd.revoke_token_cmd
    assert revoked.token_id == 3


def test_findings_parser_accepts_note_and_assignee() -> None:
    import argparse

    from sentinelsx.cli.commands import findings_cmd

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    findings_cmd.add_parser(subparsers)

    args = parser.parse_args(
        [
            "findings",
            "--assignee",
            "alice",
            "--id",
            "abc123",
            "--set-status",
            "confirmed",
            "--note",
            "reproduced",
        ]
    )
    assert args.assignee == "alice"
    assert args.note == "reproduced"
    assert args.func is findings_cmd.run


# -- web -------------------------------------------------------------------


def test_bearer_token_reads_and_triages(isolated_audit, auth_client) -> None:
    finding = _persist(_target())
    raw, _ = create_token("ophelia", name="ci")

    response = auth_client.get("/api/v1/findings", headers=_bearer(raw))
    assert response.status_code == 200
    assert response.get_json()["total"] >= 1

    # no CSRF header: bearer credentials are header-borne and immune to CSRF
    triage = auth_client.post(
        f"/api/v1/findings/{finding.id}/triage",
        json={"status": "confirmed", "note": "validated twice"},
        headers=_bearer(raw),
    )
    assert triage.status_code == 200
    assert _status(finding.id) == "confirmed"

    entries = [
        entry
        for entry in get_audit_logger().read_entries()
        if entry["action"] == "findings.triage"
    ]
    assert entries
    assert entries[-1]["user"] == "ophelia"
    assert "note: validated twice" in entries[-1]["details"]


def test_viewer_token_is_read_only(auth_client) -> None:
    finding = _persist(_target())
    raw, _ = create_token("vince")

    assert (
        auth_client.get("/api/v1/findings", headers=_bearer(raw)).status_code
        == 200
    )
    denied = auth_client.post(
        f"/api/v1/findings/{finding.id}/triage",
        json={"status": "confirmed"},
        headers=_bearer(raw),
    )
    assert denied.status_code == 403
    assert _status(finding.id) == "new"


def test_invalid_expired_and_revoked_tokens_are_refused(db_url, auth_client) -> None:
    assert (
        auth_client.get(
            "/api/v1/findings", headers=_bearer("sx_nope")
        ).status_code
        == 401
    )

    raw, row = create_token("ophelia")
    _expire(int(row.id))
    assert (
        auth_client.get("/api/v1/findings", headers=_bearer(raw)).status_code
        == 401
    )

    raw2, row2 = create_token("ophelia", name="live")
    assert (
        auth_client.get("/api/v1/findings", headers=_bearer(raw2)).status_code
        == 200
    )
    revoke_token(int(row2.id))
    assert (
        auth_client.get("/api/v1/findings", headers=_bearer(raw2)).status_code
        == 401
    )

    # the cookie flow still works and still requires CSRF
    login = auth_client.post(
        "/api/login", json={"username": "ophelia", "password": "operatorpw"}
    )
    assert login.status_code == 200
    assert auth_client.get("/api/v1/findings").status_code == 200
    assert (
        auth_client.post(
            f"/api/v1/findings/{_persist(_target()).id}/triage",
            json={"status": "confirmed"},
        ).status_code
        == 403
    )


def test_note_only_triage_and_validation(isolated_audit, auth_client) -> None:
    finding = _persist(_target())
    raw, _ = create_token("ophelia")

    noted = auth_client.post(
        f"/api/v1/findings/{finding.id}/triage",
        json={"note": "reviewed logs, no action needed yet"},
        headers=_bearer(raw),
    )
    assert noted.status_code == 200
    assert _status(finding.id) == "new"

    notes = [
        entry
        for entry in get_audit_logger().read_entries()
        if entry["action"] == "findings.triage"
    ]
    assert notes and "note: reviewed logs" in notes[-1]["details"]

    bad_type = auth_client.post(
        f"/api/v1/findings/{finding.id}/triage",
        json={"note": 5},
        headers=_bearer(raw),
    )
    assert bad_type.status_code == 400

    blank = auth_client.post(
        f"/api/v1/findings/{finding.id}/triage",
        json={"note": "   "},
        headers=_bearer(raw),
    )
    assert blank.status_code == 400
    assert "nothing to change" in blank.get_json()["error"]

    too_long = auth_client.post(
        f"/api/v1/findings/{finding.id}/triage",
        json={"note": "x" * 2001},
        headers=_bearer(raw),
    )
    assert too_long.status_code == 400


def test_assignee_filters_across_surfaces(auth_client) -> None:
    login = auth_client.post(
        "/api/login", json={"username": "alice", "password": "adminpw"}
    )
    assert login.status_code == 200
    target = _target()
    mine = _persist(target, "mine")
    _persist(target, "someone else")
    assert F.apply_triage([mine.id], assignee="alice", actor="alice")[0] == 1

    assert [f.id for f in F.load_findings(assignee="alice", target=target)] == [
        mine.id
    ]
    assert F.count_findings(assignee="alice", target=target) == 1
    summary = F.summarize_findings(assignee="alice", target=target)
    assert summary["total"] == 1

    payload = auth_client.get(
        f"/api/v1/findings?target={target}&assignee=alice"
    ).get_json()
    assert payload["total"] == 1
    assert payload["findings"][0]["title"] == "mine"

    summary_api = auth_client.get(
        f"/api/v1/findings/summary?target={target}&assignee=alice"
    ).get_json()
    assert summary_api["summary"]["total"] == 1

    exported = auth_client.get(
        f"/api/v1/findings/export?format=jsonl&target={target}&assignee=alice"
    )
    assert len([line for line in exported.get_data(as_text=True).splitlines() if line]) == 1

    page = auth_client.get(f"/findings?target={target}&assignee=alice")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "mine" in text and "someone else" not in text
    assert 'value="alice"' in text

    empty = auth_client.get(f"/findings?target={target}&assignee=nobody")
    assert "No findings match" in empty.get_data(as_text=True)
