"""Tests for Batch 17: the portfolio drift overview."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from sentinelsx.cli.main import main
from sentinelsx.core import database
from sentinelsx.core import findings as F
from sentinelsx.core.coverage import portfolio_drift
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.core.targets import add_target
from sentinelsx.web.server import create_app


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'drift.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


def _finding(target: str, **overrides: Any) -> F.Finding:
    data: dict[str, Any] = {
        "module": "webapp",
        "category": "web-vuln",
        "title": "drift finding",
        "severity": "medium",
        "target": target,
    }
    data.update(overrides)
    return F.Finding(**data)


def _add_scan(
    target_id: int,
    host: str,
    *,
    started_at: datetime,
    module: str = "scan",
) -> int:
    session = database.get_session()
    try:
        row = database.Scan(
            target_id=target_id,
            module=module,
            target=host,
            scan_type=module,
            status="finished",
            started_at=started_at,
            finished_at=started_at,
        )
        session.add(row)
        session.commit()
        session.refresh(row)
        return int(row.id)
    finally:
        session.close()


def _seed_portfolio() -> dict[str, Any]:
    """Create critical/high/baseline/stable/never/retired change profiles."""
    now = datetime.now(timezone.utc)
    critical = add_target("drift-critical.unit.local", criticality="critical")
    high = add_target("drift-high.unit.local", criticality="high")
    baseline = add_target("drift-baseline.unit.local")
    stable = add_target("drift-stable.unit.local")
    never = add_target("drift-never.unit.local")
    retired = add_target("drift-retired.unit.local", status="retired")

    first = _add_scan(
        critical["id"], critical["host"], started_at=now - timedelta(days=4)
    )
    second = _add_scan(
        critical["id"], critical["host"], started_at=now - timedelta(days=1)
    )
    F.save_findings(
        [_finding(critical["host"], title="old low", severity="low")], run_id=first
    )
    F.save_findings(
        [
            _finding(critical["host"], title="old low", severity="low"),
            _finding(critical["host"], title="new critical", severity="critical"),
        ],
        run_id=second,
    )

    _add_scan(high["id"], high["host"], started_at=now - timedelta(days=4))
    high_second = _add_scan(
        high["id"], high["host"], started_at=now - timedelta(days=1)
    )
    F.save_findings(
        [
            _finding(high["host"], title="new high", severity="high"),
            _finding(high["host"], title="new info", severity="info"),
        ],
        run_id=high_second,
    )

    baseline_run = _add_scan(
        baseline["id"], baseline["host"], started_at=now - timedelta(days=1)
    )
    F.save_findings(
        [_finding(baseline["host"], title="baseline medium", severity="medium")],
        run_id=baseline_run,
    )

    stable_first = _add_scan(
        stable["id"], stable["host"], started_at=now - timedelta(days=4)
    )
    stable_second = _add_scan(
        stable["id"], stable["host"], started_at=now - timedelta(days=1)
    )
    for run_id in (stable_first, stable_second):
        F.save_findings(
            [_finding(stable["host"], title="stable medium", severity="medium")],
            run_id=run_id,
        )

    retired_first = _add_scan(
        retired["id"], retired["host"], started_at=now - timedelta(days=4)
    )
    retired_second = _add_scan(
        retired["id"], retired["host"], started_at=now - timedelta(days=1)
    )
    F.save_findings(
        [_finding(retired["host"], title="retired old", severity="low")],
        run_id=retired_first,
    )
    F.save_findings(
        [_finding(retired["host"], title="retired new", severity="critical")],
        run_id=retired_second,
    )

    return {
        "critical": critical,
        "high": high,
        "baseline": baseline,
        "stable": stable,
        "never": never,
        "retired": retired,
    }


# -- core -----------------------------------------------------------------------


def test_portfolio_drift_ranks_assets_by_new_severity(db_url) -> None:
    _seed_portfolio()

    data = portfolio_drift()
    summary = data["summary"]
    assert summary["targets_considered"] == 5
    assert summary["assets_with_runs"] == 4
    assert summary["assets_changed"] == 3
    assert summary["baseline_assets"] == 1
    assert summary["new"] == 4
    assert summary["resolved"] == 0
    assert summary["unchanged"] == 2
    assert summary["new_by_severity"] == {
        "info": 1,
        "low": 0,
        "medium": 1,
        "high": 1,
        "critical": 1,
    }
    assert summary["truncated"] is False
    assert summary["include_retired"] is False
    assert summary["include_unchanged"] is False

    hosts = [row["host"] for row in data["targets"]]
    assert hosts == [
        "drift-critical.unit.local",
        "drift-high.unit.local",
        "drift-baseline.unit.local",
    ]
    critical, high, baseline = data["targets"]
    assert critical["new"] == 1
    assert critical["unchanged"] == 1
    assert critical["net"] == 1
    assert critical["new_by_severity"]["critical"] == 1
    assert critical["from_run"]["id"] < critical["to_run"]["id"]
    assert high["new"] == 2
    assert high["new_by_severity"]["high"] == 1
    assert high["new_by_severity"]["info"] == 1
    assert baseline["baseline"] is True
    assert baseline["from_run"] is None
    assert baseline["new"] == 1
    assert baseline["new_by_severity"]["medium"] == 1

    host_set = {row["host"] for row in data["targets"]}
    assert "drift-stable.unit.local" not in host_set
    assert "drift-never.unit.local" not in host_set
    assert "drift-retired.unit.local" not in host_set


def test_portfolio_drift_include_flags_and_limit(db_url) -> None:
    _seed_portfolio()

    with_retired = portfolio_drift(include_retired=True)
    summary = with_retired["summary"]
    assert summary["targets_considered"] == 6
    assert summary["assets_with_runs"] == 5
    assert summary["assets_changed"] == 4
    assert summary["new"] == 5
    assert summary["resolved"] == 1
    retired_hosts = {row["host"] for row in with_retired["targets"]}
    assert "drift-retired.unit.local" in retired_hosts

    with_unchanged = portfolio_drift(include_unchanged=True)
    all_hosts = [row["host"] for row in with_unchanged["targets"]]
    assert "drift-stable.unit.local" in all_hosts
    assert len(all_hosts) == 4
    stable = next(
        row for row in with_unchanged["targets"] if row["host"] == "drift-stable.unit.local"
    )
    assert stable["new"] == 0
    assert stable["resolved"] == 0
    assert stable["unchanged"] == 1
    assert stable["baseline"] is False

    capped = portfolio_drift(limit=1)
    assert len(capped["targets"]) == 1
    assert capped["targets"][0]["host"] == "drift-critical.unit.local"
    assert capped["summary"]["truncated"] is True
    assert capped["summary"]["new"] == 4

    roomy = portfolio_drift(limit=10000)
    assert roomy["summary"]["truncated"] is False
    assert len(roomy["targets"]) == 3


def test_portfolio_drift_handles_an_empty_portfolio(db_url) -> None:
    empty = portfolio_drift()
    assert empty["summary"]["targets_considered"] == 0
    assert empty["summary"]["assets_with_runs"] == 0
    assert empty["summary"]["assets_changed"] == 0
    assert empty["targets"] == []

    add_target("drift-only-never.unit.local")
    only_never = portfolio_drift(include_unchanged=True)
    assert only_never["summary"]["targets_considered"] == 1
    assert only_never["summary"]["assets_with_runs"] == 0
    assert only_never["targets"] == []


# -- CLI ------------------------------------------------------------------------


def test_cli_drift_prints_ranked_changes(db_url, capsys) -> None:
    _seed_portfolio()

    assert main(["targets", "drift", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["assets_changed"] == 3
    assert payload["targets"][0]["host"] == "drift-critical.unit.local"
    assert payload["targets"][0]["new_by_severity"]["critical"] == 1

    assert main(["targets", "drift"]) == 0
    text = capsys.readouterr().out
    assert "Portfolio drift" in text
    assert "drift-critical.unit.local" in text
    assert "3 asset(s) with changes" in text
    assert "3 of 4 scanned asset(s) changed" in text
    assert "1 baseline" in text

    assert main(["targets", "drift", "--limit", "1"]) == 0
    assert "capped at 1" in capsys.readouterr().out

    assert main(["targets", "drift", "--include-unchanged", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert {row["host"] for row in payload["targets"]} >= {
        "drift-stable.unit.local",
        "drift-critical.unit.local",
    }
    assert len(payload["targets"]) == 4

    assert main(["targets", "drift", "--include-unchanged"]) == 0
    assert "4 asset(s) compared" in capsys.readouterr().out


def test_cli_drift_reports_an_empty_portfolio(db_url, capsys) -> None:
    assert main(["targets", "drift"]) == 0
    assert "no asset changed" in capsys.readouterr().out

    assert main(["targets", "drift", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["assets_changed"] == 0
    assert payload["targets"] == []


# -- web ------------------------------------------------------------------------


def test_web_drift_endpoint_and_inventory_panel(db_url) -> None:
    _seed_portfolio()
    client = create_app().test_client()

    response = client.get("/api/v1/targets/drift")
    assert response.status_code == 200
    body = response.get_json()
    assert body["summary"]["assets_changed"] == 3
    assert body["targets"][0]["host"] == "drift-critical.unit.local"
    assert body["generated_at"]

    for flag in ("include_retired=1", "include_unchanged=yes"):
        flagged = client.get(f"/api/v1/targets/drift?{flag}")
        assert flagged.status_code == 200
    retired = client.get("/api/v1/targets/drift?include_retired=1").get_json()
    assert "drift-retired.unit.local" in {
        row["host"] for row in retired["targets"]
    }
    unchanged = client.get("/api/v1/targets/drift?include_unchanged=1").get_json()
    assert "drift-stable.unit.local" in {
        row["host"] for row in unchanged["targets"]
    }

    limited = client.get("/api/v1/targets/drift?limit=1")
    assert limited.status_code == 200
    assert len(limited.get_json()["targets"]) == 1
    assert limited.get_json()["summary"]["truncated"] is True

    assert client.get("/api/v1/targets/drift?limit=no").status_code == 400
    assert client.get("/api/v1/targets/drift?limit=0").status_code == 400

    page = client.get("/targets")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    drift_html = html.split("Portfolio drift", 1)[1].split("Inventory", 1)[0]
    assert "Portfolio drift" in html
    assert "drift-critical.unit.local" in drift_html
    assert "drift-stable.unit.local" not in drift_html
    assert "scanned asset(s) changed" in drift_html
    assert "baseline" in drift_html
    assert "/api/v1/targets/drift" in drift_html


def test_web_inventory_panel_handles_no_changes(db_url) -> None:
    client = create_app().test_client()
    never = add_target("web-drift-never.unit.local")
    assert never["host"] == "web-drift-never.unit.local"

    page = client.get("/targets")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "Portfolio drift" in html
    assert "No asset changed between its two latest runs." in html

    empty = client.get("/api/v1/targets/drift").get_json()
    assert empty["summary"]["assets_with_runs"] == 0
    assert empty["targets"] == []
