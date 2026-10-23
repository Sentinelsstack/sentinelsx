"""Tests for Batch 15: asset freshness and per-asset finding trends."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from sentinelsx.cli.main import main
from sentinelsx.core import database
from sentinelsx.core import findings as F
from sentinelsx.core.coverage import (
    FRESHNESS_BUCKETS,
    days_since,
    freshness_bucket,
    inventory_summary,
    stale_targets,
    target_trend,
)
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.core.targets import add_target
from sentinelsx.web.server import create_app


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'freshness.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


def _finding(target: str, **overrides: Any) -> F.Finding:
    data: dict[str, Any] = {
        "module": "webapp",
        "category": "web-vuln",
        "title": "freshness finding",
        "severity": "medium",
        "target": target,
    }
    data.update(overrides)
    return F.Finding(**data)


def _add_scan(
    target_id: int | None,
    host: str,
    *,
    started_at: datetime | None = None,
    module: str = "scan",
) -> int:
    moment = started_at or datetime.now(timezone.utc)
    session = database.get_session()
    try:
        row = database.Scan(
            target_id=target_id,
            module=module,
            target=host,
            scan_type=module,
            status="finished",
            started_at=moment,
            finished_at=moment,
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return int(row.id)
    finally:
        session.close()


# -- freshness primitives -------------------------------------------------------


def test_days_since_and_freshness_buckets() -> None:
    now = datetime(2026, 10, 23, 12, 0, tzinfo=timezone.utc)
    assert days_since(None, now=now) is None
    assert days_since(now - timedelta(days=3), now=now) == 3
    assert days_since("2026-10-20T12:00:00+00:00", now=now) == 3
    assert days_since(now + timedelta(days=2), now=now) == 0
    assert days_since("not a date", now=now) is None

    assert freshness_bucket(None, now=now) == "never"
    assert freshness_bucket(now, now=now) == "fresh"
    assert freshness_bucket(now - timedelta(days=7), now=now) == "fresh"
    assert freshness_bucket(now - timedelta(days=8), now=now) == "aging"
    assert freshness_bucket(now - timedelta(days=30), now=now) == "aging"
    assert freshness_bucket(now - timedelta(days=31), now=now) == "stale"
    assert freshness_bucket("garbage", now=now) == "never"
    assert FRESHNESS_BUCKETS == ("fresh", "aging", "stale", "never")


# -- portfolio freshness --------------------------------------------------------


def test_inventory_summary_reports_freshness_and_scan_due(db_url) -> None:
    now = datetime.now(timezone.utc)
    fresh = add_target("fresh.unit.local", criticality="high")
    aging = add_target("aging.unit.local")
    stale = add_target("stale.unit.local", criticality="critical")
    retired = add_target("retired.unit.local", status="retired")
    add_target("cold.unit.local")

    _add_scan(fresh["id"], fresh["host"], started_at=now - timedelta(days=1))
    _add_scan(aging["id"], aging["host"], started_at=now - timedelta(days=20))
    _add_scan(stale["id"], stale["host"], started_at=now - timedelta(days=90))
    _add_scan(retired["id"], retired["host"], started_at=now - timedelta(days=90))

    coverage = inventory_summary()["coverage"]
    assert coverage["freshness"]["fresh"] == 1
    assert coverage["freshness"]["aging"] == 1
    assert coverage["freshness"]["stale"] == 2
    assert coverage["freshness"]["never"] == 1
    # scan-due only counts active/monitoring assets.
    assert coverage["needs_scan"] == 2
    assert coverage["oldest_scan_days"] == 90
    assert coverage["scanned"] == 4

    ranked = {row["host"]: row for row in inventory_summary()["top_targets"]}
    assert ranked["fresh.unit.local"]["freshness"] == "fresh"
    assert ranked["fresh.unit.local"]["days_since_run"] == 1
    assert ranked["cold.unit.local"]["freshness"] == "never"
    assert ranked["cold.unit.local"]["days_since_run"] is None


def test_stale_targets_orders_never_scanned_before_old_scans(db_url) -> None:
    now = datetime.now(timezone.utc)
    never_critical = add_target("never-critical.unit.local", criticality="critical")
    stale_high = add_target("stale-high.unit.local", criticality="high")
    add_target("never-high.unit.local", criticality="high")
    fresh = add_target("fresh.unit.local")
    aging = add_target("aging.unit.local")
    retired = add_target("retired.unit.local", status="retired")

    _add_scan(stale_high["id"], stale_high["host"], started_at=now - timedelta(days=90))
    _add_scan(fresh["id"], fresh["host"], started_at=now - timedelta(days=1))
    _add_scan(aging["id"], aging["host"], started_at=now - timedelta(days=20))
    _add_scan(retired["id"], retired["host"], started_at=now - timedelta(days=90))

    worklist = stale_targets(days=30)
    assert [row["host"] for row in worklist] == [
        "never-critical.unit.local",
        "never-high.unit.local",
        "stale-high.unit.local",
    ]
    assert worklist[0]["freshness"] == "never"
    assert worklist[0]["days_since_run"] is None
    assert worklist[0]["risk_score"] == 0
    assert worklist[2]["freshness"] == "stale"
    assert worklist[2]["days_since_run"] == 90
    assert never_critical["id"] == worklist[0]["id"]
    assert fresh["id"] not in {row["id"] for row in worklist}
    assert aging["id"] not in {row["id"] for row in worklist}

    with_retired = stale_targets(days=30, include_retired=True)
    assert any(row["id"] == retired["id"] for row in with_retired)

    with pytest.raises(ValueError):
        stale_targets(days=-1)


# -- per-asset trend ------------------------------------------------------------


def test_target_trend_is_chronological_and_tracks_new_resolved(db_url) -> None:
    now = datetime.now(timezone.utc)
    row = add_target("trend.unit.local", criticality="high")
    lookup = add_target("trend.unit.local.evil", criticality="critical")

    first = _add_scan(row["id"], row["host"], started_at=now - timedelta(days=40))
    second = _add_scan(row["id"], row["host"], started_at=now - timedelta(days=20))
    third = _add_scan(row["id"], row["host"], started_at=now - timedelta(days=2))

    shared = {"title": "shared issue", "severity": "critical"}
    F.save_findings(
        [
            _finding(row["host"], **shared),
            _finding(row["host"], title="resolved issue", severity="high"),
        ],
        run_id=first,
    )
    F.save_findings(
        [
            _finding(row["host"], **shared),
            _finding(row["host"], title="middle issue", severity="medium"),
        ],
        run_id=second,
    )
    F.save_findings(
        [
            _finding(row["host"], title="middle issue", severity="medium"),
            _finding(row["host"], title="new issue", severity="critical"),
        ],
        run_id=third,
    )
    lookalike_run = _add_scan(
        lookup["id"], lookup["host"], started_at=now - timedelta(days=1)
    )
    F.save_findings(
        [_finding(lookup["host"], title="lookalike", severity="critical")],
        run_id=lookalike_run,
    )

    trend = target_trend(row["id"])
    assert trend is not None
    assert trend["freshness"] == "fresh"
    assert trend["days_since_run"] == 2
    assert trend["summary"]["run_count"] == 3
    assert [entry["run_id"] for entry in trend["runs"]] == [first, second, third]
    assert [entry["findings"] for entry in trend["runs"]] == [2, 2, 2]
    assert [entry["new_findings"] for entry in trend["runs"]] == [2, 1, 1]
    assert [entry["resolved_findings"] for entry in trend["runs"]] == [0, 1, 1]
    assert trend["runs"][0]["by_severity"]["critical"] == 1
    assert trend["runs"][0]["by_severity"]["high"] == 1
    assert trend["summary"]["latest_findings"] == 2
    assert trend["summary"]["peak_findings"] == 2
    assert trend["summary"]["change"] == 0
    assert trend["summary"]["trend"] == "stable"
    assert trend["summary"]["new_findings"] == 1
    assert trend["summary"]["resolved_findings"] == 1

    window = target_trend(row["id"], limit=2)
    assert window is not None
    assert [entry["run_id"] for entry in window["runs"]] == [second, third]
    assert window["summary"]["run_count"] == 2
    assert window["runs"][0]["new_findings"] == 2  # baseline of the window
    assert window["runs"][1]["new_findings"] == 1
    assert window["summary"]["trend"] == "stable"

    assert target_trend(9999) is None


def test_target_trend_handles_an_asset_without_runs(db_url) -> None:
    row = add_target("quiet.unit.local")
    trend = target_trend(row["id"])
    assert trend is not None
    assert trend["runs"] == []
    assert trend["freshness"] == "never"
    assert trend["days_since_run"] is None
    assert trend["summary"]["run_count"] == 0
    assert trend["summary"]["latest_findings"] == 0
    assert trend["summary"]["trend"] == "stable"


# -- CLI ------------------------------------------------------------------------


def test_cli_stale_lists_scan_due_assets(db_url, capsys) -> None:
    now = datetime.now(timezone.utc)
    stale = add_target("cli-stale.unit.local", criticality="high")
    add_target("cli-never.unit.local")
    fresh = add_target("cli-fresh.unit.local")
    _add_scan(stale["id"], stale["host"], started_at=now - timedelta(days=90))
    _add_scan(fresh["id"], fresh["host"], started_at=now - timedelta(days=1))

    assert main(["targets", "stale", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["days"] == 30
    assert {row["host"] for row in payload["targets"]} == {
        "cli-stale.unit.local",
        "cli-never.unit.local",
    }

    assert main(["targets", "stale", "--days", "7"]) == 0
    text = capsys.readouterr().out
    assert "Scan-due assets" in text
    assert "cli-stale.unit.local" in text
    assert "cli-fresh.unit.local" not in text

    assert main(["targets", "stale", "--days", "-1"]) == 2
    assert "days must be" in capsys.readouterr().out


def test_cli_trend_prints_runs_and_summary(db_url, capsys) -> None:
    now = datetime.now(timezone.utc)
    row = add_target("cli-trend.unit.local", criticality="high")
    first = _add_scan(row["id"], row["host"], started_at=now - timedelta(days=30))
    second = _add_scan(row["id"], row["host"], started_at=now - timedelta(days=2))
    F.save_findings([_finding(row["host"], title="one", severity="high")], run_id=first)
    F.save_findings(
        [
            _finding(row["host"], title="one", severity="high"),
            _finding(row["host"], title="two", severity="critical"),
        ],
        run_id=second,
    )

    assert main(["targets", "trend", "--id", str(row["id"]), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["run_count"] == 2
    assert payload["summary"]["trend"] == "rising"
    assert [entry["run_id"] for entry in payload["runs"]] == [first, second]

    assert main(["targets", "trend", "--id", str(row["id"]), "--limit", "1"]) == 0
    text = capsys.readouterr().out
    assert "Finding trend - cli-trend.unit.local" in text
    assert "1 run(s)" in text
    assert "stable" in text

    assert main(["targets", "trend", "--id", "9999"]) == 1
    assert "no such target" in capsys.readouterr().out


# -- reports --------------------------------------------------------------------


def test_report_inventory_includes_freshness(db_url, tmp_path) -> None:
    from sentinelsx.cli.commands import report_cmd

    now = datetime.now(timezone.utc)
    row = add_target("report-fresh.unit.local", criticality="high")
    add_target("report-never.unit.local")
    _add_scan(row["id"], row["host"], started_at=now - timedelta(days=90))

    out = tmp_path / "inventory.json"
    args = type(
        "Args",
        (),
        dict(
            input=None,
            from_db=True,
            format="json",
            output=str(out),
            target=None,
            module=None,
            severity=None,
            status=None,
            tag=None,
            limit=None,
            include_triaged=False,
            title=None,
            inventory=True,
        ),
    )()
    assert report_cmd.run(args) == 0
    coverage = json.loads(out.read_text(encoding="utf-8"))["inventory"]["coverage"]
    assert coverage["freshness"]["stale"] == 1
    assert coverage["freshness"]["never"] == 1
    assert coverage["needs_scan"] == 2


# -- web console ----------------------------------------------------------------


def test_web_freshness_and_trend_endpoints(db_url) -> None:
    now = datetime.now(timezone.utc)
    client = create_app().test_client()
    row = add_target("web-trend.unit.local", criticality="high")
    add_target("web-never.unit.local")
    first = _add_scan(row["id"], row["host"], started_at=now - timedelta(days=40))
    second = _add_scan(row["id"], row["host"], started_at=now - timedelta(days=2))
    F.save_findings([_finding(row["host"], title="one", severity="high")], run_id=first)
    F.save_findings(
        [
            _finding(row["host"], title="one", severity="high"),
            _finding(row["host"], title="two", severity="critical"),
        ],
        run_id=second,
    )

    stale = client.get("/api/v1/targets/stale?days=30")
    assert stale.status_code == 200
    payload = stale.get_json()
    assert payload["count"] == 1
    assert payload["targets"][0]["host"] == "web-never.unit.local"
    assert client.get("/api/v1/targets/stale?days=no").status_code == 400
    assert client.get("/api/v1/targets/stale?days=-1").status_code == 400

    trend = client.get(f"/api/v1/targets/{row['id']}/trend")
    assert trend.status_code == 200
    body = trend.get_json()
    assert body["freshness"] == "fresh"
    assert body["summary"]["trend"] == "rising"
    assert [entry["run_id"] for entry in body["runs"]] == [first, second]
    assert client.get(
        f"/api/v1/targets/{row['id']}/trend?limit=no"
    ).status_code == 400
    assert client.get("/api/v1/targets/9999/trend").status_code == 404

    profile = client.get(f"/api/v1/targets/{row['id']}/profile")
    assert profile.status_code == 200
    assert profile.get_json()["freshness"] == "fresh"
    assert profile.get_json()["days_since_run"] == 2

    page = client.get(f"/targets/{row['id']}")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "Finding trend" in html
    assert "rising" in html
    assert "coverage <b>fresh</b>" in html

    inventory_page = client.get("/targets")
    assert inventory_page.status_code == 200
    assert "need a rescan" in inventory_page.get_data(as_text=True)
