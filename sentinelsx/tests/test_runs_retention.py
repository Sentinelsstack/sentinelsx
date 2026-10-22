"""Tests for Batch 11: run storage accounting and retention."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace
from uuid import uuid4

import pytest

from sentinelsx.cli.commands import admin_cmd
from sentinelsx.core import database
from sentinelsx.core import findings as F
from sentinelsx.core.audit import get_audit_logger
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.core.runs import (
    get_run,
    list_runs,
    prune_runs,
    record_run,
    storage_stats,
)
from sentinelsx.web import jobs as jobs_module
from sentinelsx.web.server import create_app

JWT_SECRET = "test-run-retention-secret"


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'retention.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


@pytest.fixture()
def client(db_url):
    jobs_module.reset_manager()
    return create_app().test_client()


@pytest.fixture()
def isolated_audit(tmp_path, monkeypatch):
    import sentinelsx.core.audit as audit_mod

    monkeypatch.setenv("SENTINELSX_DATA_DIR", str(tmp_path / "audit-retention"))
    audit_mod._logger = None
    yield
    audit_mod._logger = None


def _target() -> str:
    return f"retention-{uuid4().hex[:8]}.local"


def _old() -> datetime:
    return datetime(2020, 1, 1, tzinfo=timezone.utc)


def _cutoff() -> datetime:
    """A cutoff between the 2020 fixtures and runs created by the test."""
    return datetime(2021, 1, 1, tzinfo=timezone.utc)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stored_run_id(target: str) -> int | None:
    with database.get_session() as session:
        return (
            session.query(database.FindingRecord)
            .filter(database.FindingRecord.target == target)
            .one()
            .run_id
        )


def _finding(target: str, title: str = "retention finding") -> F.Finding:
    return F.Finding(
        module="webapp",
        category="web-vuln",
        title=title,
        severity="high",
        target=target,
    )


def _run(
    target: str,
    *,
    module: str = "webapp",
    raw: str = "",
    status: str = "finished",
    started_at: datetime | None = None,
) -> int:
    return record_run(
        module,
        target,
        status=status,
        raw_result=raw,
        started_at=started_at or _now(),
    )


def _server_args(**overrides):
    values = {
        "older_than": 30,
        "raw_only": False,
        "module": None,
        "target": None,
        "yes": False,
        "vacuum": False,
        "json": True,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_storage_stats_and_raw_byte_accounting(db_url) -> None:
    target = _target()
    raw = '{"banner": "caf\u00e9"}'
    run_id = _run(target, module="scan", raw=raw)
    assert F.save_findings([_finding(target)], run_id=run_id) == 1

    stats = storage_stats()
    assert stats["runs"] == 1
    assert stats["findings"] == 1
    assert stats["linked_findings"] == 1
    assert stats["raw_runs"] == 1
    assert stats["raw_bytes"] == len(raw.encode("utf-8"))
    assert stats["database_bytes"] > 0
    assert stats["runs_by_status"] == {"finished": 1}
    assert stats["runs_by_module"] == {"scan": 1}
    assert stats["oldest_run"] is not None
    assert stats["newest_run"] is not None

    detail = get_run(run_id)
    assert detail is not None
    assert detail["raw_bytes"] == len(raw.encode("utf-8"))
    listed = list_runs(target=target)
    assert listed[0]["raw_bytes"] == len(raw.encode("utf-8"))


def test_dry_run_reports_without_changing_anything(db_url) -> None:
    target = _target()
    old = _run(target, raw='{"old": true}', started_at=_old())
    fresh = _run(target)
    active = _run(target, status="running", started_at=_old())
    assert F.save_findings([_finding(target)], run_id=old) == 1
    with database.get_session() as session:
        session.add(database.Vulnerability(scan_id=old, name="legacy child"))
        session.commit()

    report = prune_runs(_cutoff(), dry_run=True)
    assert report == {
        "dry_run": True,
        "raw_only": False,
        "matched": 1,
        "changed": 0,
        "detached_findings": 1,
        "deleted_vulnerabilities": 1,
        "freed_bytes": len('{"old": true}'),
        "skipped_active": 1,
    }
    assert get_run(old) is not None
    assert get_run(fresh) is not None
    assert get_run(active) is not None
    assert _stored_run_id(target) == old


def test_delete_run_keeps_findings_and_removes_legacy_archive(db_url) -> None:
    target = _target()
    old = _run(target, raw='{"old": true}', started_at=_old())
    fresh = _run(target)
    active = _run(target, status="running", started_at=_old())
    assert F.save_findings([_finding(target)], run_id=old) == 1
    with database.get_session() as session:
        session.add(database.Vulnerability(scan_id=old, name="legacy child"))
        session.commit()

    report = prune_runs(_cutoff(), dry_run=False)
    assert report["matched"] == 1
    assert report["changed"] == 1
    assert report["detached_findings"] == 1
    assert report["deleted_vulnerabilities"] == 1
    assert report["freed_bytes"] == len('{"old": true}')

    assert get_run(old) is None
    assert get_run(fresh) is not None
    assert get_run(active) is not None
    stored = F.load_findings(target=target)
    assert len(stored) == 1
    assert _stored_run_id(target) is None
    with database.get_session() as session:
        assert session.query(database.Vulnerability).count() == 0
    assert storage_stats()["linked_findings"] == 0


def test_raw_only_clears_archive_but_keeps_rows_and_links(db_url) -> None:
    target = _target()
    old = _run(target, raw='{"old": true}', started_at=_old())
    other = _run(target, raw='{"fresh": true}')
    assert F.save_findings([_finding(target)], run_id=old) == 1

    report = prune_runs(_cutoff(), raw_only=True, dry_run=False)
    assert report["matched"] == 1
    assert report["changed"] == 1
    assert report["detached_findings"] == 0
    assert report["deleted_vulnerabilities"] == 0
    assert report["freed_bytes"] == len('{"old": true}')
    assert get_run(old) is not None
    assert get_run(old)["raw_bytes"] == 0  # type: ignore[index]
    assert get_run(other)["raw_bytes"] == len('{"fresh": true}')  # type: ignore[index]
    assert _stored_run_id(target) == old


def test_prune_scope_is_limited_by_module_and_target(db_url) -> None:
    prefix = f"scope-{uuid4().hex[:6]}-"
    in_scope = _run(prefix + "a.local", module="scan", started_at=_old())
    other_module = _run(prefix + "a.local", module="webapp", started_at=_old())
    other_target = _run("elsewhere.local", module="scan", started_at=_old())

    report = prune_runs(
        _cutoff(), module="scan", target=prefix, dry_run=False
    )
    assert report["matched"] == 1
    assert get_run(in_scope) is None
    assert get_run(other_module) is not None
    assert get_run(other_target) is not None


def test_cli_prune_runs_dry_run_and_yes_audit(
    isolated_audit, db_url, capsys
) -> None:
    target = _target()
    old = _run(target, raw='{"old": true}', started_at=_old())
    assert F.save_findings([_finding(target)], run_id=old) == 1

    assert admin_cmd.prune_runs_cmd(_server_args()) == 0
    dry = json.loads(capsys.readouterr().out)
    assert dry["dry_run"] is True
    assert dry["matched"] == 1
    assert dry["changed"] == 0
    assert get_run(old) is not None

    assert admin_cmd.prune_runs_cmd(_server_args(yes=True, vacuum=True)) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["changed"] == 1
    assert report["detached_findings"] == 1
    assert report["vacuumed"] is True
    assert get_run(old) is None
    assert _stored_run_id(target) is None
    actions = [entry["action"] for entry in get_audit_logger().read_entries()]
    assert "runs.prune" in actions


def test_cli_storage_and_parser_wiring(db_url, capsys) -> None:
    target = _target()
    _run(target, raw="x" * 32)

    assert admin_cmd.storage_cmd(SimpleNamespace(json=True)) == 0
    stats = json.loads(capsys.readouterr().out)
    assert stats["runs"] == 1
    assert stats["raw_bytes"] == 32

    import argparse

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    admin_cmd.add_parser(subparsers)
    args = parser.parse_args(
        [
            "admin",
            "prune-runs",
            "--older-than",
            "7",
            "--raw-only",
            "--module",
            "scan",
            "--yes",
        ]
    )
    assert args.func is admin_cmd.prune_runs_cmd
    assert args.raw_only is True
    assert args.older_than == 7
    storage_args = parser.parse_args(["admin", "storage", "--json"])
    assert storage_args.func is admin_cmd.storage_cmd


def test_cli_bad_cutoff_and_blank_scope_are_usage_errors(db_url, capsys) -> None:
    assert admin_cmd.prune_runs_cmd(_server_args(older_than=0, yes=True)) == 2
    assert "at least 1 day" in capsys.readouterr().out
    assert admin_cmd.prune_runs_cmd(_server_args(target="   ", yes=True)) == 2
    assert "target must not be blank" in capsys.readouterr().out
    assert admin_cmd.prune_runs_cmd(_server_args(module=" ", yes=True)) == 2
    assert "module must not be blank" in capsys.readouterr().out


def test_core_rejects_a_blank_scope(db_url) -> None:
    old = _run(_target(), started_at=_old())
    with pytest.raises(ValueError, match="target must not be blank"):
        prune_runs(_cutoff(), target="   ", dry_run=False)
    with pytest.raises(ValueError, match="module must not be blank"):
        prune_runs(_cutoff(), module="   ", dry_run=False)
    assert get_run(old) is not None


def test_runs_api_storage_and_prune(client) -> None:
    target = _target()
    old = _run(target, raw='{"old": true}', started_at=_old())
    assert F.save_findings([_finding(target)], run_id=old) == 1

    storage = client.get("/api/v1/runs/storage")
    assert storage.status_code == 200
    assert storage.get_json()["storage"]["raw_bytes"] == len('{"old": true}')

    bad = client.post("/api/v1/runs/prune", json={})
    assert bad.status_code == 400
    bad = client.post("/api/v1/runs/prune", json={"older_than_days": 0})
    assert bad.status_code == 400
    bad = client.post(
        "/api/v1/runs/prune", json={"older_than_days": 7, "target": "  "}
    )
    assert bad.status_code == 400
    assert "target must not be blank" in bad.get_json()["error"]
    bad = client.post(
        "/api/v1/runs/prune", json={"older_than_days": 7, "module": "  "}
    )
    assert bad.status_code == 400
    assert "module must not be blank" in bad.get_json()["error"]
    bad = client.post(
        "/api/v1/runs/prune",
        json={"older_than_days": 7, "dry_run": False},
    )
    assert bad.status_code == 400
    assert "confirm=true" in bad.get_json()["error"]

    dry = client.post("/api/v1/runs/prune", json={"older_than_days": 7})
    assert dry.status_code == 200
    assert dry.get_json()["dry_run"] is True
    assert dry.get_json()["changed"] == 0
    assert get_run(old) is not None

    applied = client.post(
        "/api/v1/runs/prune",
        json={"older_than_days": 7, "dry_run": False, "confirm": True},
    )
    assert applied.status_code == 200
    body = applied.get_json()
    assert body["changed"] == 1
    assert body["detached_findings"] == 1
    assert get_run(old) is None
    assert _stored_run_id(target) is None


def test_runs_api_prune_raw_only_and_audit(
    isolated_audit, client
) -> None:
    target = _target()
    old = _run(target, raw='{"old": true}', started_at=_old())
    response = client.post(
        "/api/v1/runs/prune",
        json={
            "older_than_days": 7,
            "raw_only": True,
            "dry_run": False,
            "confirm": True,
        },
    )
    assert response.status_code == 200
    assert response.get_json()["changed"] == 1
    assert get_run(old)["raw_bytes"] == 0  # type: ignore[index]
    actions = [entry["action"] for entry in get_audit_logger().read_entries()]
    assert "runs.prune" in actions


def test_runs_prune_api_is_admin_only(db_url) -> None:
    from sentinelsx.core.auth import create_user
    from sentinelsx.web.auth import AuthConfig

    create_user("alice", "adminpw", role="admin")
    create_user("ophelia", "operatorpw", role="operator")
    create_user("vince", "viewerpw", role="viewer")
    app = create_app(AuthConfig(jwt_secret=JWT_SECRET))
    jobs_module.reset_manager()

    def login(client, username: str, password: str) -> str:
        response = client.post(
            "/api/login", json={"username": username, "password": password}
        )
        assert response.status_code == 200
        return response.get_json()["csrf_token"]

    for username, password, expected in (
        ("vince", "viewerpw", 403),
        ("ophelia", "operatorpw", 403),
        ("alice", "adminpw", 200),
    ):
        client = app.test_client()
        csrf = login(client, username, password)
        response = client.post(
            "/api/v1/runs/prune",
            json={"older_than_days": 7},
            headers={"X-SX-CSRF": csrf},
        )
        assert response.status_code == expected, username
    assert app.test_client().post(
        "/api/v1/runs/prune", json={"older_than_days": 7}
    ).status_code == 401


def test_runs_pages_show_storage_and_raw_sizes(client) -> None:
    target = _target()
    run_id = _run(target, module="scan", raw="x" * 1024)
    page = client.get(f"/runs?target={target}")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert "Storage" in text
    assert "raw archive" in text
    assert "1.0 KiB" in text

    detail = client.get(f"/runs/{run_id}")
    body = detail.get_data(as_text=True)
    assert "raw archive" in body
    assert "1.0 KiB" in body
