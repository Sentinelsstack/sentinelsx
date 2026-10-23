"""Tests for Batch 13: the persisted target/asset inventory."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest
from sqlalchemy import create_engine, inspect, text

from sentinelsx.cli.main import main
from sentinelsx.core import database
from sentinelsx.core import findings as F
from sentinelsx.core.auth import create_user
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.core.targets import (
    add_target,
    count_targets,
    delete_target,
    export_targets,
    find_target,
    get_target,
    import_targets,
    list_targets,
    normalise_host,
    normalise_tags,
    update_target,
)
from sentinelsx.web.auth import AuthConfig
from sentinelsx.web.server import create_app


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'targets.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


def _finding(target: str, **overrides):
    data: dict[str, Any] = {
        "module": "webapp",
        "category": "web-vuln",
        "title": "unit finding",
        "severity": "medium",
        "target": target,
    }
    data.update(overrides)
    return F.Finding(**data)


def _add_scan(target_id: int, host: str) -> int:
    session = database.get_session()
    try:
        row = database.Scan(
            target_id=target_id,
            module="scan",
            target=host,
            scan_type="scan",
            status="finished",
            started_at=datetime.now(timezone.utc),
            finished_at=datetime.now(timezone.utc),
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return int(row.id)
    finally:
        session.close()


# -- schema and migration ------------------------------------------------------


def test_schema_v9_adds_inventory_columns(db_url) -> None:
    assert database.SCHEMA_VERSION == 9
    with database.get_session() as session:
        version = session.execute(
            text("SELECT version FROM schema_version WHERE id = 1")
        ).scalar_one()
    assert version == 9
    engine = database._engine
    assert engine is not None
    inspector = inspect(engine)
    columns = {col["name"] for col in inspector.get_columns("targets")}
    assert {"tags", "criticality", "status", "owner", "updated_at"} <= columns


def test_migration_v8_v9_backfills_existing_targets(tmp_path) -> None:
    path = tmp_path / "legacy.db"
    url = f"sqlite:///{path.as_posix()}"
    engine = create_engine(url)
    with engine.begin() as conn:
        conn.execute(
            text(
                "CREATE TABLE schema_version (id INTEGER PRIMARY KEY, version INTEGER NOT NULL)"
            )
        )
        conn.execute(text("INSERT INTO schema_version (id, version) VALUES (1, 8)"))
        conn.execute(
            text(
                "CREATE TABLE targets ("
                "id INTEGER PRIMARY KEY, name VARCHAR(128) NOT NULL, "
                "host VARCHAR(255) NOT NULL, ip VARCHAR(45), "
                "description TEXT NOT NULL DEFAULT '', created_by INTEGER, "
                "created_at DATETIME NOT NULL)"
            )
        )
        conn.execute(
            text(
                "INSERT INTO targets (name, host, description, created_at) "
                "VALUES ('legacy', 'legacy.local', '', '2026-01-02 03:04:05')"
            )
        )
    engine.dispose()

    init_db(url)
    try:
        row = find_target("legacy.local")
        assert row is not None
        assert row["status"] == "active"
        assert row["criticality"] == "info"
        assert row["tags"] == []
        assert row["updated_at"] == row["created_at"]
    finally:
        dispose_engine()


# -- validation ----------------------------------------------------------------


def test_normalise_host_accepts_urls_and_rejects_ranges() -> None:
    assert normalise_host("https://App.Example.COM/path") == "app.example.com"
    assert normalise_host("10.0.0.5") == "10.0.0.5"
    with pytest.raises(ValueError, match="invalid target host"):
        normalise_host("10.0.0.0/24")


def test_normalise_tags_sorts_dedupes_and_validates() -> None:
    assert normalise_tags("Prod, pci ;prod") == ["pci", "prod"]
    assert normalise_tags(["Web", "web", "api"]) == ["api", "web"]
    with pytest.raises(ValueError, match="invalid tag"):
        normalise_tags(["bad tag"])
    with pytest.raises(ValueError, match="at most"):
        normalise_tags([f"tag-{index}" for index in range(21)])


# -- CRUD and rollups ----------------------------------------------------------


def test_add_list_update_and_find_targets(db_url) -> None:
    created = add_target(
        "https://app.unit.local/login",
        name="billing api",
        ip="10.0.0.5",
        description="customer facing",
        tags=["Prod", "pci"],
        criticality="high",
        status="monitoring",
        owner="alice",
    )
    assert created["host"] == "app.unit.local"
    assert created["tags"] == ["pci", "prod"]
    assert created["stats"]["findings"]["total"] == 0
    found = find_target("APP.UNIT.LOCAL")
    assert found is not None
    assert found["id"] == created["id"]

    with pytest.raises(ValueError, match="already in the inventory"):
        add_target("app.unit.local")

    add_target("dev.unit.local", tags=["dev"])
    assert count_targets() == 2
    assert [row["host"] for row in list_targets(tag="prod")] == ["app.unit.local"]
    assert [row["host"] for row in list_targets(status="monitoring")] == [
        "app.unit.local"
    ]
    assert [row["host"] for row in list_targets(criticality="high")] == [
        "app.unit.local"
    ]
    assert [row["host"] for row in list_targets(search="billing")] == [
        "app.unit.local"
    ]

    updated = update_target(
        created["id"],
        criticality="critical",
        tags=["prod"],
        owner="",
        actor="tester",
    )
    assert updated["criticality"] == "critical"
    assert updated["tags"] == ["prod"]
    assert updated["owner"] == ""

    missing = get_target(9999)
    assert missing is None
    with pytest.raises(LookupError):
        update_target(9999, status="retired")
    with pytest.raises(ValueError, match="unknown target field"):
        update_target(created["id"], secret="x")


def test_target_rollups_count_open_findings_runs_and_schedules(db_url) -> None:
    row = add_target("rollup.unit.local", criticality="high")
    F.save_findings(
        [
            _finding("rollup.unit.local", title="open", severity="high"),
            _finding("rollup.unit.local", title="closed", severity="low", port=443),
        ]
    )
    closed = [f for f in F.load_findings(target="rollup.unit.local") if f.title == "closed"]
    assert len(closed) == 1
    F.apply_triage([closed[0].id], status="closed")

    run_id = _add_scan(row["id"], "rollup.unit.local")
    session = database.get_session()
    try:
        session.add(
            database.WorkflowSchedule(
                name="rollup-schedule",
                profile="unit",
                workflow_json="{}",
                target="rollup.unit.local",
                trigger_type="daily",
                hour=2,
                minute=0,
                persist=True,
                enabled=True,
            )
        )
        session.commit()
    finally:
        session.close()

    fetched = get_target(row["id"])
    assert fetched is not None
    stats = fetched["stats"]
    assert stats["findings"]["total"] == 2
    assert stats["findings"]["open"] == 1
    assert stats["findings"]["by_severity"]["high"] == 1
    assert stats["runs"]["total"] == 1
    assert stats["runs"]["last_status"] == "finished"
    assert stats["schedules"] == 1
    assert run_id > 0


def test_delete_target_detaches_runs_and_keeps_findings(db_url) -> None:
    row = add_target("detach.unit.local")
    scan_id = _add_scan(row["id"], "detach.unit.local")
    assert F.save_findings([_finding("detach.unit.local")], run_id=scan_id) == 1

    assert delete_target(row["id"], actor="tester") is True
    assert get_target(row["id"]) is None
    assert delete_target(row["id"]) is False

    session = database.get_session()
    try:
        scan = session.get(database.Scan, scan_id)
        assert scan is not None
        assert scan.target_id is None
    finally:
        session.close()
    assert len(F.load_findings(target="detach.unit.local")) == 1


# -- import / export -----------------------------------------------------------


def test_import_upserts_and_skips_invalid_rows(db_url, tmp_path) -> None:
    add_target("existing.unit.local", owner="alice")
    source = tmp_path / "assets.csv"
    source.write_text(
        "host,name,tags,criticality,status,owner\n"
        "existing.unit.local,Renamed,\"prod,web\",high,active,bob\n"
        "https://new.unit.local/app,New,dev,low,monitoring,carol\n"
        "bad host,Invalid,,low,active,\n",
        encoding="utf-8",
    )

    result = import_targets(source)
    assert result["imported"] == 1
    assert result["updated"] == 1
    assert result["skipped"] == 1
    assert len(result["errors"]) == 1

    existing = find_target("existing.unit.local")
    assert existing is not None
    assert existing["name"] == "Renamed"
    assert existing["tags"] == ["prod", "web"]
    assert existing["owner"] == "bob"
    new = find_target("new.unit.local")
    assert new is not None
    assert new["status"] == "monitoring"


def test_export_json_and_csv_round_trip(db_url, tmp_path) -> None:
    add_target("export.unit.local", tags=["a", "b"], criticality="high", owner="alice")
    json_path = tmp_path / "assets.json"
    csv_path = tmp_path / "assets.csv"

    json_result = export_targets(json_path)
    assert json_result["count"] == 1
    payload = json.loads(json_path.read_text(encoding="utf-8"))
    assert payload[0]["host"] == "export.unit.local"
    assert payload[0]["tags"] == ["a", "b"]
    assert "stats" not in payload[0]

    csv_result = export_targets(csv_path)
    assert csv_result["count"] == 1
    header = csv_path.read_text(encoding="utf-8").splitlines()[0]
    assert header == "host,name,ip,description,tags,criticality,status,owner"

    with pytest.raises(ValueError, match="cannot infer"):
        export_targets(tmp_path / "assets.txt")


# -- CLI ------------------------------------------------------------------------


def test_cli_targets_add_list_update_and_remove(db_url, capsys) -> None:
    code = main(
        [
            "targets",
            "add",
            "cli.unit.local",
            "--tag",
            "Prod",
            "--criticality",
            "high",
            "--owner",
            "alice",
            "--json",
        ]
    )
    assert code == 0
    created = json.loads(capsys.readouterr().out)
    target_id = created["id"]
    assert created["tags"] == ["prod"]

    assert main(["targets", "list", "--tag", "prod", "--json"]) == 0
    listed = json.loads(capsys.readouterr().out)
    assert listed["total"] == 1
    assert listed["targets"][0]["host"] == "cli.unit.local"

    code = main(
        [
            "targets",
            "update",
            "--id",
            str(target_id),
            "--status",
            "retired",
            "--clear-tags",
            "--clear-owner",
            "--json",
        ]
    )
    assert code == 0
    updated = json.loads(capsys.readouterr().out)
    assert updated["status"] == "retired"
    assert updated["tags"] == []
    assert updated["owner"] == ""

    assert main(["targets", "show", "--id", str(target_id), "--json"]) == 0
    shown = json.loads(capsys.readouterr().out)
    assert shown["stats"]["findings"]["total"] == 0

    assert main(["targets", "remove", "--id", str(target_id), "--json"]) == 0
    assert "deleted" in capsys.readouterr().out

    assert main(["targets", "show", "--id", str(target_id)]) == 1
    assert "no such target" in capsys.readouterr().out
    assert main(["targets", "add", "bad host"]) == 2
    assert "invalid target host" in capsys.readouterr().out


def test_cli_targets_import_and_export(db_url, tmp_path, capsys) -> None:
    source = tmp_path / "assets.json"
    source.write_text(
        json.dumps(
            [
                {
                    "host": "imported.unit.local",
                    "tags": ["cli"],
                    "criticality": "medium",
                }
            ]
        ),
        encoding="utf-8",
    )
    assert main(["targets", "import", str(source), "--json"]) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["imported"] == 1

    destination = tmp_path / "out.json"
    assert main(["targets", "export", str(destination), "--json"]) == 0
    exported = json.loads(capsys.readouterr().out)
    assert exported["count"] == 1
    assert json.loads(destination.read_text(encoding="utf-8"))[0]["host"] == (
        "imported.unit.local"
    )


# -- web console ---------------------------------------------------------------


def test_web_target_api_and_page(db_url) -> None:
    client = create_app().test_client()
    created = client.post(
        "/api/v1/targets",
        json={
            "host": "https://web.unit.local/app",
            "name": "web",
            "tags": "Prod, pci",
            "criticality": "high",
            "owner": "alice",
        },
    )
    assert created.status_code == 201
    row = created.get_json()["target"]
    assert row["host"] == "web.unit.local"
    assert row["tags"] == ["pci", "prod"]
    target_id = row["id"]

    duplicate = client.post("/api/v1/targets", json={"host": "web.unit.local"})
    assert duplicate.status_code == 400
    invalid = client.post("/api/v1/targets", json={"host": "10.0.0.0/24"})
    assert invalid.status_code == 400
    assert client.post("/api/v1/targets", json={}).status_code == 400
    assert client.get("/api/v1/targets?limit=no").status_code == 400
    assert client.get("/api/v1/targets?status=unknown").status_code == 400

    listed = client.get("/api/v1/targets?tag=prod&status=active")
    assert listed.status_code == 200
    body = listed.get_json()
    assert body["total"] == 1
    assert body["targets"][0]["stats"]["findings"]["total"] == 0

    detail = client.get(f"/api/v1/targets/{target_id}")
    assert detail.status_code == 200
    assert detail.get_json()["target"]["owner"] == "alice"

    patched = client.patch(
        f"/api/v1/targets/{target_id}",
        json={"status": "retired", "criticality": "critical"},
    )
    assert patched.status_code == 200
    assert patched.get_json()["target"]["status"] == "retired"
    assert client.patch(f"/api/v1/targets/{target_id}", json={}).status_code == 400
    assert client.patch("/api/v1/targets/9999", json={"status": "retired"}).status_code == 404

    page = client.get("/targets")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "web.unit.local" in html
    assert "Add a target" in html

    assert client.delete(f"/api/v1/targets/{target_id}").status_code == 200
    assert client.get(f"/api/v1/targets/{target_id}").status_code == 404
    assert client.delete(f"/api/v1/targets/{target_id}").status_code == 404


def test_web_target_delete_detaches_runs_and_keeps_findings(db_url) -> None:
    client = create_app().test_client()
    row = client.post(
        "/api/v1/targets", json={"host": "api-detach.unit.local"}
    ).get_json()["target"]
    scan_id = _add_scan(row["id"], row["host"])
    assert F.save_findings([_finding(row["host"])], run_id=scan_id) == 1

    deleted = client.delete(f"/api/v1/targets/{row['id']}")
    assert deleted.status_code == 200
    assert deleted.get_json()["runs"] == "detached"
    assert deleted.get_json()["findings"] == "kept"

    session = database.get_session()
    try:
        scan = session.get(database.Scan, scan_id)
        assert scan is not None and scan.target_id is None
    finally:
        session.close()
    assert len(F.load_findings(target=row["host"])) == 1


def test_viewer_can_read_but_not_mutate_targets(db_url) -> None:
    create_user("targets-viewer", "viewerpw", role="viewer")
    client = create_app(AuthConfig(jwt_secret="unit-targets-viewer-secret")).test_client()
    login = client.post(
        "/api/login", json={"username": "targets-viewer", "password": "viewerpw"}
    )
    assert login.status_code == 200
    cookie = client.get_cookie("sx_csrf")
    assert cookie is not None
    headers = {"X-SX-CSRF": cookie.value}

    assert client.get("/api/v1/targets").status_code == 200
    assert client.get("/targets").status_code == 200
    denied = client.post(
        "/api/v1/targets", json={"host": "viewer.unit.local"}, headers=headers
    )
    assert denied.status_code == 403
    assert client.patch(
        "/api/v1/targets/1", json={"status": "retired"}, headers=headers
    ).status_code == 403
    assert client.delete("/api/v1/targets/1", headers=headers).status_code == 403
