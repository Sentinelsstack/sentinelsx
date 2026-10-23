"""Tests for Batch 16: the per-asset change feed."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from sentinelsx.cli.main import main
from sentinelsx.core import coverage, database
from sentinelsx.core import findings as F
from sentinelsx.core.coverage import target_changes
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.core.targets import add_target
from sentinelsx.web.server import create_app


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'changes.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


def _finding(target: str, **overrides: Any) -> F.Finding:
    data: dict[str, Any] = {
        "module": "webapp",
        "category": "web-vuln",
        "title": "change finding",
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


def _seed_two_runs(host: str, target_id: int) -> tuple[int, int]:
    """Create run1 (shared+gone) and run2 (shared+fresh+fresh2)."""
    now = datetime.now(timezone.utc)
    first = _add_scan(target_id, host, started_at=now - timedelta(days=2))
    second = _add_scan(target_id, host, started_at=now - timedelta(days=1))
    F.save_findings(
        [
            _finding(host, title="shared issue", severity="high"),
            _finding(host, title="gone issue", severity="critical"),
        ],
        run_id=first,
    )
    F.save_findings(
        [
            _finding(host, title="shared issue", severity="high"),
            _finding(host, title="fresh critical", severity="critical"),
            _finding(host, title="fresh low", severity="low"),
        ],
        run_id=second,
    )
    return first, second


# -- core -----------------------------------------------------------------------


def test_target_changes_names_new_and_resolved_findings(db_url) -> None:
    row = add_target("changes.unit.local", criticality="high")
    lookalike = add_target("changes.unit.local.evil", criticality="critical")
    first, second = _seed_two_runs(row["host"], row["id"])

    # A run against a look-alike host must never leak into this asset's feed.
    lookalike_run = _add_scan(
        lookalike["id"],
        lookalike["host"],
        started_at=datetime.now(timezone.utc) - timedelta(hours=1),
    )
    F.save_findings(
        [_finding(lookalike["host"], title="lookalike issue", severity="critical")],
        run_id=lookalike_run,
    )

    changes = target_changes(row["id"])
    assert changes is not None
    assert changes["target"]["host"] == "changes.unit.local"
    assert changes["from_run"]["id"] == first
    assert changes["to_run"]["id"] == second
    assert changes["summary"] == {
        "baseline": False,
        "new": 2,
        "resolved": 1,
        "unchanged": 1,
        "net": 1,
        "new_by_severity": {
            "info": 0,
            "low": 1,
            "medium": 0,
            "high": 0,
            "critical": 1,
        },
        "resolved_by_severity": {
            "info": 0,
            "low": 0,
            "medium": 0,
            "high": 0,
            "critical": 1,
        },
        "truncated": False,
    }
    assert [item["title"] for item in changes["new"]] == [
        "fresh critical",
        "fresh low",
    ]
    assert [item["title"] for item in changes["resolved"]] == ["gone issue"]
    assert {item["severity"] for item in changes["new"]} == {"critical", "low"}
    assert all(item["id"] for item in changes["new"])
    assert all(item["fingerprint"] for item in changes["resolved"])

    # Only the two newest runs are compared, so an issue resolved earlier is
    # not reported again when a third run arrives.
    third = _add_scan(
        row["id"], row["host"], started_at=datetime.now(timezone.utc)
    )
    F.save_findings(
        [
            _finding(row["host"], title="shared issue", severity="high"),
            _finding(row["host"], title="fresh critical", severity="critical"),
        ],
        run_id=third,
    )
    latest = target_changes(row["id"])
    assert latest is not None
    assert latest["from_run"]["id"] == second
    assert latest["to_run"]["id"] == third
    assert latest["summary"]["new"] == 0
    assert latest["summary"]["resolved"] == 1
    assert [item["title"] for item in latest["resolved"]] == ["fresh low"]
    assert latest["summary"]["unchanged"] == 2

    assert target_changes(99999) is None


def test_target_changes_baseline_and_no_runs(db_url) -> None:
    row = add_target("quiet-changes.unit.local")
    empty = target_changes(row["id"])
    assert empty is not None
    assert empty["from_run"] is None
    assert empty["to_run"] is None
    assert empty["summary"]["baseline"] is True
    assert empty["summary"]["new"] == 0
    assert empty["summary"]["resolved"] == 0
    assert empty["new"] == []
    assert empty["resolved"] == []

    run = _add_scan(row["id"], row["host"])
    F.save_findings(
        [
            _finding(row["host"], title="first issue", severity="high"),
            _finding(row["host"], title="second issue", severity="info"),
        ],
        run_id=run,
    )
    baseline = target_changes(row["id"])
    assert baseline is not None
    assert baseline["from_run"] is None
    assert baseline["to_run"]["id"] == run
    assert baseline["summary"]["baseline"] is True
    assert baseline["summary"]["new"] == 2
    assert baseline["summary"]["resolved"] == 0
    assert baseline["summary"]["unchanged"] == 0
    assert [item["title"] for item in baseline["new"]] == [
        "first issue",
        "second issue",
    ]


def test_target_changes_truncates_lists_but_keeps_totals(db_url) -> None:
    row = add_target("truncate-changes.unit.local")
    first = _add_scan(row["id"], row["host"])
    second = _add_scan(row["id"], row["host"])
    F.save_findings([_finding(row["host"], title="old issue")], run_id=first)
    F.save_findings(
        [
            _finding(row["host"], title=f"new {index}", severity="medium")
            for index in range(5)
        ],
        run_id=second,
    )

    capped = target_changes(row["id"], limit=2)
    assert capped is not None
    assert capped["summary"]["new"] == 5
    assert capped["summary"]["truncated"] is True
    assert len(capped["new"]) == 2
    assert len(capped["resolved"]) == 1

    roomy = target_changes(row["id"], limit=10000)
    assert roomy is not None
    assert roomy["summary"]["truncated"] is False
    assert len(roomy["new"]) == 5

    clamped = target_changes(row["id"], limit=0)
    assert clamped is not None
    assert len(clamped["new"]) == 1
    assert clamped["summary"]["truncated"] is True


def test_target_changes_falls_back_to_ids_when_fingerprints_are_missing(
    db_url, monkeypatch
) -> None:
    row = add_target("fallback-changes.unit.local")
    run = {"id": 42, "module": "scan", "status": "finished"}

    class _FakeFinding:
        def __init__(self, finding_id: str, title: str) -> None:
            self.id = finding_id
            self.fingerprint = ""
            self.severity = "high"
            self.title = title
            self.port = None
            self.cvss = None
            self.status = "new"
            self.module = "scan"
            self.discovered_at = "2026-10-23T00:00:00+00:00"

    monkeypatch.setattr(coverage, "list_runs", lambda **_kwargs: [run])
    monkeypatch.setattr(
        coverage,
        "load_findings",
        lambda **_kwargs: [_FakeFinding("finding-a", "a"), _FakeFinding("finding-b", "b")],
    )

    changes = target_changes(row["id"])
    assert changes is not None
    assert changes["summary"]["new"] == 2
    assert [item["id"] for item in changes["new"]] == ["finding-a", "finding-b"]


# -- CLI ------------------------------------------------------------------------


def test_cli_changes_json_and_text(db_url, capsys) -> None:
    row = add_target("cli-changes.unit.local", criticality="high")
    first, second = _seed_two_runs(row["host"], row["id"])

    assert main(["targets", "changes", "--id", str(row["id"]), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["target"]["host"] == "cli-changes.unit.local"
    assert payload["from_run"]["id"] == first
    assert payload["to_run"]["id"] == second
    assert payload["summary"]["new"] == 2
    assert payload["summary"]["resolved"] == 1
    assert [item["title"] for item in payload["new"]] == [
        "fresh critical",
        "fresh low",
    ]

    assert main(["targets", "changes", "--id", str(row["id"])]) == 0
    text = capsys.readouterr().out
    assert "Changes since previous run - cli-changes.unit.local" in text
    assert "New findings" in text
    assert "Resolved findings" in text
    assert "fresh critical" in text
    assert "gone issue" in text

    assert main(["targets", "changes", "--id", "99999"]) == 1
    assert "no such target" in capsys.readouterr().out


def test_cli_changes_reports_a_baseline_and_truncation(db_url, capsys) -> None:
    row = add_target("cli-baseline.unit.local")
    run = _add_scan(row["id"], row["host"])
    F.save_findings(
        [
            _finding(row["host"], title="first issue", severity="critical"),
            _finding(row["host"], title="second issue", severity="low"),
        ],
        run_id=run,
    )

    assert main(["targets", "changes", "--id", str(row["id"]), "--limit", "1"]) == 0
    text = capsys.readouterr().out
    assert "baseline" in text
    assert "New findings (2)" in text
    assert "capped at 1" in text

    assert main(["targets", "changes", "--id", str(row["id"]), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["baseline"] is True
    assert payload["summary"]["new"] == 2
    assert payload["from_run"] is None


# -- web ------------------------------------------------------------------------


def test_web_change_feed_endpoint_and_page(db_url) -> None:
    client = create_app().test_client()
    row = add_target("web-changes.unit.local", criticality="high")
    first, second = _seed_two_runs(row["host"], row["id"])

    response = client.get(f"/api/v1/targets/{row['id']}/changes")
    assert response.status_code == 200
    body = response.get_json()
    assert body["target"]["host"] == "web-changes.unit.local"
    assert body["from_run"]["id"] == first
    assert body["to_run"]["id"] == second
    assert body["summary"]["new"] == 2
    assert body["summary"]["resolved"] == 1
    assert body["summary"]["truncated"] is False
    assert body["new"][0]["title"] == "fresh critical"

    limited = client.get(f"/api/v1/targets/{row['id']}/changes?limit=1")
    assert limited.status_code == 200
    assert limited.get_json()["summary"]["truncated"] is True
    assert len(limited.get_json()["new"]) == 1

    assert client.get(
        f"/api/v1/targets/{row['id']}/changes?limit=no"
    ).status_code == 400
    assert client.get(
        f"/api/v1/targets/{row['id']}/changes?limit=0"
    ).status_code == 400
    assert client.get("/api/v1/targets/99999/changes").status_code == 404

    page = client.get(f"/targets/{row['id']}")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "Changes since previous run" in html
    assert "New findings" in html
    assert "Resolved findings" in html
    assert "fresh critical" in html
    assert "gone issue" in html


def test_web_change_feed_shows_baseline_and_empty_states(db_url) -> None:
    client = create_app().test_client()
    single = add_target("web-one-run.unit.local")
    run = _add_scan(single["id"], single["host"])
    F.save_findings(
        [_finding(single["host"], title="only issue", severity="high")], run_id=run
    )
    never = add_target("web-no-runs.unit.local")

    baseline = client.get(f"/api/v1/targets/{single['id']}/changes").get_json()
    assert baseline["summary"]["baseline"] is True
    assert baseline["summary"]["new"] == 1
    assert baseline["from_run"] is None

    page = client.get(f"/targets/{single['id']}")
    html = page.get_data(as_text=True)
    assert "baseline" in html
    assert "only issue" in html
    assert "Resolved findings" not in html

    empty = client.get(f"/api/v1/targets/{never['id']}/changes").get_json()
    assert empty["to_run"] is None
    assert empty["new"] == []
    empty_page = client.get(f"/targets/{never['id']}")
    assert "nothing to compare yet" in empty_page.get_data(as_text=True)
