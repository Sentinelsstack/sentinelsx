"""Tests for Batch 10: the generic run ledger, runs API/page and CLI."""

from __future__ import annotations

from types import SimpleNamespace
from uuid import uuid4

import pytest

from sentinelsx.core import database
from sentinelsx.core import findings as F
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.core.diffing import diff_target
from sentinelsx.core.finding_map import persist_results
from sentinelsx.core.runs import (
    RUN_STATUSES,
    count_runs,
    finish_run,
    get_run,
    list_runs,
    recent_runs,
    record_run,
)
from sentinelsx.web import jobs as jobs_module
from sentinelsx.web.server import create_app


@pytest.fixture()
def client():
    jobs_module.reset_manager()
    return create_app().test_client()


def _target() -> str:
    return f"run-{uuid4().hex[:8]}.local"


def _finding(target: str, title: str = "run finding") -> F.Finding:
    return F.Finding(
        module="webapp",
        category="web-vuln",
        title=title,
        severity="high",
        target=target,
    )


def test_record_query_and_finding_count() -> None:
    target = _target()
    run_id = record_run("webapp", target, options={"depth": 2})
    stored = get_run(run_id)
    assert stored is not None
    assert stored == {
        "id": run_id,
        "module": "webapp",
        "target": target,
        "scan_type": "webapp",
        "status": "finished",
        "options": {"depth": 2},
        "started_at": stored["started_at"],
        "finished_at": stored["finished_at"],
        "error": "",
        "created_by": None,
        "finding_count": 0,
        "raw_bytes": 0,
    }
    assert stored["finished_at"] is not None

    saved = F.save_findings([_finding(target)], run_id=run_id)
    assert saved == 1
    counted = get_run(run_id)
    assert counted is not None and counted["finding_count"] == 1

    rows = list_runs(module="webapp", target=target)
    assert len(rows) == 1
    assert rows[0]["id"] == run_id
    assert rows[0]["finding_count"] == 1
    assert count_runs(module="webapp", target=target) == 1
    assert list_runs(target=f"absent-{uuid4().hex}") == []


def test_clean_run_becomes_the_diff_baseline() -> None:
    target = _target()
    first = record_run("scan", target)
    finding = F.Finding(
        module="scan",
        category="port",
        title="Open port 80 (http)",
        target=target,
        port=80,
    )
    assert F.save_findings([finding], run_id=first) == 1
    clean = record_run("scan", target)

    history = recent_runs("scan", target)
    assert [row["id"] for row in history] == [first, clean]
    assert history[0]["finding_count"] == 1
    assert history[1]["finding_count"] == 0

    result = diff_target(target)
    assert result.baseline_run == first
    assert result.current_run == clean
    assert result.added == []
    assert [f.port for f in result.resolved] == [80]


def test_running_run_can_finish_or_fail() -> None:
    target = _target()
    run_id = record_run("scan", target, status="running")
    running = get_run(run_id)
    assert running is not None
    assert running["status"] == "running"
    assert running["finished_at"] is None

    assert finish_run(run_id, status="failed", error="boom") is True
    failed = get_run(run_id)
    assert failed is not None
    assert failed["status"] == "failed"
    assert failed["error"] == "boom"
    assert failed["finished_at"] is not None

    assert finish_run(2**31 - 1) is False
    with pytest.raises(ValueError):
        record_run("scan", target, status="not-a-state")
    with pytest.raises(ValueError):
        finish_run(run_id, status="not-a-state")


def test_persist_results_records_and_binds_run() -> None:
    target = _target()
    result = {
        "target": target,
        "findings": [
            {
                "type": "reflected_xss",
                "url": f"{target}/x?q=1",
                "param": "q",
                "severity": "high",
                "confidence": "confirmed",
                "evidence": "reflected marker",
            }
        ],
    }
    assert persist_results("webapp", result, options={"profile": "safe"}) == 1
    rows = list_runs(module="webapp", target=target)
    assert len(rows) == 1
    run = rows[0]
    assert run["status"] == "finished"
    assert run["options"] == {"profile": "safe"}
    assert run["finding_count"] == 1
    found = F.load_findings(run_id=run["id"])
    assert len(found) == 1 and found[0].title == "Reflected XSS"


def test_persist_results_marks_mapping_failure() -> None:
    target = _target()
    # from_scan expects host dicts; None raises inside the adapter.
    assert persist_results("scan", {"target": target, "hosts": [None]}, target=target) == 0
    rows = list_runs(module="scan", target=target)
    assert len(rows) == 1
    assert rows[0]["status"] == "failed"
    assert "AttributeError" in rows[0]["error"]


def test_persist_results_no_persist_creates_no_run() -> None:
    target = _target()
    assert persist_results("webapp", {"target": target}, persist=False) == 0
    assert list_runs(target=target) == []


def test_persist_results_survives_ledger_failure(monkeypatch) -> None:
    """The ledger is metadata: a ledger write failure must not drop findings."""
    from sentinelsx.core import runs

    def boom(*args, **kwargs):
        raise RuntimeError("ledger unavailable")

    monkeypatch.setattr(runs, "record_run", boom)
    target = _target()
    result = {
        "target": target,
        "findings": [
            {
                "type": "reflected_xss",
                "url": f"{target}/x?q=1",
                "param": "q",
                "severity": "high",
                "confidence": "confirmed",
            }
        ],
    }
    assert persist_results("webapp", result, target=target) == 1
    stored = F.load_findings(target=target)
    assert len(stored) == 1
    assert list_runs(target=target) == []


def test_runs_api_lists_and_details(client) -> None:
    target = _target()
    run_id = record_run("recon", target, options={"mode": "dns"})
    assert F.save_findings([_finding(target)], run_id=run_id) == 1

    response = client.get(f"/api/v1/runs?target={target}")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["count"] == 1
    assert payload["total"] == 1
    assert payload["runs"][0]["id"] == run_id
    assert payload["runs"][0]["finding_count"] == 1
    assert response.headers["X-Total-Count"] == "1"

    detail = client.get(f"/api/v1/runs/{run_id}").get_json()
    assert detail["run"]["id"] == run_id
    assert detail["run"]["options"] == {"mode": "dns"}
    assert detail["total"] == 1
    assert detail["findings"][0]["target"] == target

    filtered = client.get(f"/api/v1/findings?run_id={run_id}").get_json()
    assert filtered["total"] == 1


def test_runs_api_validation_and_404(client) -> None:
    assert client.get("/api/v1/runs?status=bogus").status_code == 400
    assert client.get("/api/v1/runs?limit=ten").status_code == 400
    assert client.get("/api/v1/findings?run_id=abc").status_code == 400
    assert client.get("/api/v1/runs/99999999").status_code == 404


def test_runs_pages_render(client) -> None:
    target = _target()
    run_id = record_run("defensive", target, status="failed", error="mapping exploded")
    assert F.save_findings([_finding(target, title="page run finding")], run_id=run_id) == 1

    page = client.get(f"/runs?target={target}")
    assert page.status_code == 200
    text = page.get_data(as_text=True)
    assert f"#{run_id}" in text
    assert target in text
    assert "failed" in text

    detail = client.get(f"/runs/{run_id}")
    assert detail.status_code == 200
    body = detail.get_data(as_text=True)
    assert "Run #" in body
    assert "mapping exploded" in body
    assert "page run finding" in body
    assert f"/findings?run_id={run_id}" in body

    findings_page = client.get(f"/findings?run_id={run_id}").get_data(as_text=True)
    assert "page run finding" in findings_page

    assert client.get("/runs/99999999").status_code == 404


def test_runs_cli_parser_and_json_output(monkeypatch) -> None:
    from sentinelsx.cli.commands import runs_cmd
    from sentinelsx.cli.main import build_parser

    args = build_parser().parse_args(["runs", "--module", "scan", "--status", "failed"])
    assert args.func is runs_cmd.run
    assert args.module == "scan"
    assert args.status in RUN_STATUSES

    findings_args = build_parser().parse_args(["findings", "--run", "7"])
    assert findings_args.run == 7
    assert findings_args.func is not runs_cmd.run

    target = _target()
    record_run("scan", target, status="failed", error="cli error")
    captured: list[dict] = []
    monkeypatch.setattr(runs_cmd, "print_json", captured.append)
    assert (
        runs_cmd.run(
            SimpleNamespace(
                module="scan",
                target=target,
                status="failed",
                limit=10,
                offset=0,
                json=True,
            )
        )
        == 0
    )
    assert captured and captured[0]["runs"][0]["target"] == target


def test_migration_v6_v7_adds_run_columns_and_backfills(tmp_path) -> None:
    """A v6 ``scans`` table gains module/target/error and the target label."""
    url = f"sqlite:///{(tmp_path / 'runs-v7.db').as_posix()}"
    init_db(url)
    session = database.get_session()
    try:
        target = database.Target(name="legacy", host="legacy.local")
        session.add(target)
        session.flush()
        session.add(
            database.Scan(
                target_id=target.id,
                module="scan",
                target="legacy.local",
                scan_type="connect",
                options="{}",
                status="finished",
                raw_result="{}",
            )
        )
        session.commit()
    finally:
        session.close()
    dispose_engine()

    import sqlite3

    db_file = tmp_path / "runs-v7.db"
    conn = sqlite3.connect(db_file)
    conn.execute("DROP INDEX IF EXISTS ix_scans_module_started")
    conn.execute("DROP INDEX IF EXISTS ix_scans_target")
    conn.execute("ALTER TABLE scans DROP COLUMN module")
    conn.execute("ALTER TABLE scans DROP COLUMN target")
    conn.execute("ALTER TABLE scans DROP COLUMN error")
    conn.execute("UPDATE schema_version SET version = 6 WHERE id = 1")
    conn.commit()
    conn.close()

    try:
        init_db(url)  # runs the v6 -> v7 migration
        with database.get_session() as session:
            stored = session.query(database.Scan).one()
            assert stored.module == "scan"
            assert stored.target == "legacy.local"  # backfilled from targets.host
            assert stored.error == ""
            version = session.execute(
                database.sqlalchemy_text(
                    "SELECT version FROM schema_version WHERE id = 1"
                )
            ).scalar()
            assert version == database.SCHEMA_VERSION == 8
    finally:
        dispose_engine()
