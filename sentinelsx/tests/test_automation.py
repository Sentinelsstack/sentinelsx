"""Tests for Batch 12: workflow execution and persisted schedules."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from sqlalchemy import text

from sentinelsx.core import database
from sentinelsx.core import findings as F
from sentinelsx.core.auth import create_user
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.core.runs import list_runs
from sentinelsx.core.workflows import (
    create_schedule,
    delete_schedule,
    get_schedule,
    list_schedules,
    run_schedule,
    run_workflow,
    set_schedule_enabled,
    validate_trigger,
)
from sentinelsx.modules.automation import Step, Workflow, apply_target, validate_workflow
from sentinelsx.modules.automation import workflow as workflow_module
from sentinelsx.web import jobs as jobs_module
from sentinelsx.web.auth import AuthConfig
from sentinelsx.web.server import create_app


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'automation.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


@pytest.fixture()
def fake_scan(monkeypatch):
    def runner(context, params):
        return {
            "target": params.get("target", "unit.local"),
            "ports": [
                {
                    "port": 80,
                    "state": "open",
                    "service": "http",
                    "banner": "unit-test",
                }
            ],
        }

    monkeypatch.setitem(workflow_module.STEP_RUNNERS, "scan", runner)
    return runner


def _workflow() -> Workflow:
    return Workflow(
        name="unit-workflow",
        steps=[
            Step(
                "scan",
                params={"target": "unit.local", "ports": "80"},
                key="scan",
            )
        ],
    )


def test_schema_v8_creates_workflow_schedules(db_url) -> None:
    assert database.SCHEMA_VERSION == 8
    with database.get_session() as session:
        version = session.execute(
            text("SELECT version FROM schema_version WHERE id = 1")
        ).scalar()
    assert version == 8
    assert "workflow_schedules" in database.Base.metadata.tables
    with database.get_session() as session:
        assert session.query(database.WorkflowSchedule).count() == 0


def test_validate_workflow_reports_actionable_errors() -> None:
    bad = Workflow(
        name="bad",
        steps=[
            Step("scan", params={}, key="scan"),
            Step("defensive", params={}, key="scan"),
            Step("nope", params={}, key="other"),
        ],
    )
    errors = validate_workflow(bad)
    assert any("target is required" in item for item in errors)
    assert any("duplicate context key" in item for item in errors)
    assert any("unknown type" in item for item in errors)


def test_apply_target_overrides_only_target_steps() -> None:
    wf = _workflow()
    wf.add(Step("report", params={"format": "html", "output": "reports/x.html"}))
    clone = apply_target(wf, "target.local")
    assert clone.steps[0].params["target"] == "target.local"
    assert clone.steps[1].params == {
        "format": "html",
        "output": "reports/x.html",
    }
    assert wf.steps[0].params["target"] == "unit.local"  # original untouched


def test_run_workflow_records_ledger_and_persists_findings(db_url, fake_scan) -> None:
    result = run_workflow(
        _workflow(),
        persist=True,
        actor="tester",
        source="cli",
    )
    assert result["status"] == "finished"
    assert result["run_id"] is not None
    assert result["findings_saved"] == 1
    assert result["persistence"] == [{"step": "scan", "saved": 1}]

    workflows = list_runs(module="workflow")
    assert workflows[0]["id"] == result["run_id"]
    assert workflows[0]["target"] == "unit.local"
    assert workflows[0]["status"] == "finished"
    scans = list_runs(module="scan")
    assert scans and scans[0]["finding_count"] == 1
    assert F.load_findings(target="unit.local")


def test_run_workflow_rejects_invalid_workflow(db_url) -> None:
    with pytest.raises(ValueError, match="invalid workflow"):
        run_workflow(Workflow(name="empty", steps=[]))


def test_schedule_crud_and_scheduled_run(db_url, fake_scan) -> None:
    created = create_schedule(
        "nightly-unit",
        _workflow(),
        trigger_type="daily",
        hour=2,
        minute=30,
        persist=True,
        actor="tester",
    )
    assert created["trigger"] == "daily at 02:30"
    assert created["next_run"] is not None
    fetched = get_schedule(created["id"])
    assert fetched is not None
    assert fetched["name"] == "nightly-unit"
    assert [row["id"] for row in list_schedules()] == [created["id"]]

    with pytest.raises(ValueError, match="already exists"):
        create_schedule(
            "nightly-unit",
            _workflow(),
            trigger_type="interval",
            interval_minutes=10,
        )

    paused = set_schedule_enabled(created["id"], False)
    assert paused["enabled"] is False
    paused_row = get_schedule(created["id"])
    assert paused_row is not None
    assert paused_row["next_run"] is None

    result = run_schedule(created["id"], actor="tester")
    assert result["status"] == "finished"
    after = get_schedule(created["id"])
    assert after is not None
    assert after["last_status"] == "finished"
    assert after["last_run_id"] == result["run_id"]

    assert delete_schedule(created["id"]) is True
    assert get_schedule(created["id"]) is None
    assert delete_schedule(created["id"]) is False


def test_validate_trigger_ranges() -> None:
    with pytest.raises(ValueError):
        validate_trigger("daily", hour=24, minute=0)
    with pytest.raises(ValueError):
        validate_trigger("daily", hour=2, minute=60)
    with pytest.raises(ValueError):
        validate_trigger("interval", interval_minutes=0)
    with pytest.raises(ValueError):
        validate_trigger("interval", interval_minutes=10081)
    with pytest.raises(ValueError):
        validate_trigger("unknown")


def test_schedule_rejects_invalid_profile_name(db_url, fake_scan) -> None:
    with pytest.raises(ValueError, match="schedule name"):
        create_schedule(
            "../escape",
            _workflow(),
            trigger_type="daily",
            hour=1,
            minute=0,
        )


def test_scheduler_syncs_persisted_rows(db_url, fake_scan) -> None:
    from sentinelsx.modules.automation import Scheduler

    sched = Scheduler(load_schedules=False)
    sched.start()
    try:
        row = create_schedule(
            "scheduler-unit",
            _workflow(),
            trigger_type="interval",
            interval_minutes=60,
        )
        assert sched.sync_schedule(row["id"]) is True
        job = sched._scheduler.get_job(f"schedule-{row['id']}")
        assert job is not None
        assert sched.remove_schedule(row["id"]) is True
    finally:
        sched.shutdown()


def test_web_workflow_and_schedule_api(db_url, monkeypatch) -> None:
    jobs_module.reset_manager()
    client = create_app().test_client()
    listed = client.get("/api/v1/workflows")
    assert listed.status_code == 200
    assert listed.get_json()["workflows"][0]["name"] == "full-assessment"
    assert client.get("/workflows").status_code == 200
    assert client.get("/schedules").status_code == 200

    created = client.post(
        "/api/v1/schedules",
        json={
            "name": "api-unit",
            "profile": "full-assessment",
            "trigger_type": "interval",
            "interval_minutes": 30,
            "enabled": True,
            "persist": False,
        },
    )
    assert created.status_code == 201
    schedule_id = created.get_json()["schedule"]["id"]
    assert client.get("/api/v1/schedules").get_json()["count"] == 1

    paused = client.patch(
        f"/api/v1/schedules/{schedule_id}", json={"enabled": False}
    )
    assert paused.status_code == 200
    assert paused.get_json()["schedule"]["enabled"] is False

    started = client.post(f"/api/v1/schedules/{schedule_id}/run")
    assert started.status_code == 202
    assert started.get_json()["job"]["command"] == "schedule"
    jobs_module.get_job_manager().cancel(started.get_json()["job"]["id"])

    deleted = client.delete(f"/api/v1/schedules/{schedule_id}")
    assert deleted.status_code == 200
    assert client.get("/api/v1/schedules").get_json()["count"] == 0


def test_web_workflow_run_starts_a_job(db_url, monkeypatch) -> None:
    jobs_module.reset_manager()
    client = create_app().test_client()
    response = client.post(
        "/api/v1/workflows/run",
        json={"profile": "full-assessment", "target": "unit.local", "persist": False},
    )
    assert response.status_code == 202
    payload = response.get_json()
    assert payload["job"]["command"] == "workflow"
    assert payload["job"]["argv"][:4] == [
        "workflow",
        "run",
        "--profile",
        "full-assessment",
    ]
    jobs_module.get_job_manager().cancel(payload["job"]["id"])


def test_web_rejects_invalid_schedule_payload(db_url) -> None:
    client = create_app().test_client()
    response = client.post(
        "/api/v1/schedules",
        json={
            "name": "bad",
            "profile": "does-not-exist",
            "trigger_type": "daily",
            "hour": 2,
            "minute": 0,
        },
    )
    assert response.status_code == 400
    assert (
        "cannot load" in response.get_json()["error"]
        or "profile" in response.get_json()["error"]
    )


def test_run_workflow_enforces_scope(db_url, fake_scan, tmp_path) -> None:
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text("include:\n  - other.local\n", encoding="utf-8")
    with pytest.raises(PermissionError):
        run_workflow(_workflow(), scope=str(scope_file))

    scope_file.write_text("include:\n  - unit.local\n", encoding="utf-8")
    result = run_workflow(_workflow(), scope=str(scope_file))
    assert result["status"] == "finished"


def test_schedule_stores_scope_and_refuses_out_of_scope(
    db_url, fake_scan, tmp_path
) -> None:
    denied = tmp_path / "denied.yaml"
    denied.write_text("include:\n  - other.local\n", encoding="utf-8")
    with pytest.raises(PermissionError):
        create_schedule(
            "scoped-bad",
            _workflow(),
            trigger_type="daily",
            hour=1,
            minute=0,
            target="unit.local",
            scope=str(denied),
        )

    allowed = tmp_path / "allowed.yaml"
    allowed.write_text("include:\n  - unit.local\n", encoding="utf-8")
    row = create_schedule(
        "scoped-ok",
        _workflow(),
        trigger_type="daily",
        hour=1,
        minute=0,
        target="unit.local",
        scope=str(allowed),
    )
    assert row["scope"] == str(allowed)
    assert row["target"] == "unit.local"
    stored = get_schedule(row["id"])
    assert stored is not None
    assert stored["scope"] == str(allowed)


def test_viewer_cannot_manage_schedules(db_url) -> None:
    jobs_module.reset_manager()
    create_user("vince", "viewerpw", role="viewer")
    client = create_app(AuthConfig(jwt_secret="unit-viewer-secret")).test_client()
    login = client.post(
        "/api/login", json={"username": "vince", "password": "viewerpw"}
    )
    assert login.status_code == 200
    cookie = client.get_cookie("sx_csrf")
    assert cookie is not None
    headers = {"X-SX-CSRF": cookie.value}

    assert client.get("/api/v1/schedules").status_code == 200
    denied_create = client.post(
        "/api/v1/schedules",
        json={"name": "viewer-unit", "trigger_type": "interval", "interval_minutes": 5},
        headers=headers,
    )
    assert denied_create.status_code == 403
    denied_run = client.post(
        "/api/v1/workflows/run",
        json={"profile": "full-assessment"},
        headers=headers,
    )
    assert denied_run.status_code == 403


def test_cli_workflow_validate_and_list(tmp_path, capsys) -> None:
    from sentinelsx.cli.commands import workflow_cmd

    path = tmp_path / "workflow.yaml"
    path.write_text(
        "name: cli-unit\nsteps:\n  - type: transform\n    params:\n"
        "      recipe: [to_hex]\n      input: hi\n",
        encoding="utf-8",
    )
    args = SimpleNamespace(
        workflow_action="validate",
        profile=None,
        file=str(path),
        json=True,
    )
    assert workflow_cmd.run(args) == 0
    assert '"valid": true' in capsys.readouterr().out

    listing = SimpleNamespace(workflow_action="list", json=True)
    assert workflow_cmd.run(listing) == 0
    assert "full-assessment" in capsys.readouterr().out
