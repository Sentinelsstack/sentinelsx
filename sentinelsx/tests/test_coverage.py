"""Tests for Batch 14: asset coverage, risk rollups and target drill-down."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any

import pytest

from sentinelsx.cli.main import main
from sentinelsx.core import database
from sentinelsx.core import findings as F
from sentinelsx.core.coverage import (
    CRITICALITY_MULTIPLIER,
    SEVERITY_RISK,
    inventory_summary,
    risk_score,
    target_profile,
)
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.core.runs import list_runs
from sentinelsx.core.targets import add_target
from sentinelsx.web.server import create_app


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'coverage.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


def _finding(target: str, **overrides: Any) -> F.Finding:
    data: dict[str, Any] = {
        "module": "webapp",
        "category": "web-vuln",
        "title": "coverage finding",
        "severity": "medium",
        "target": target,
    }
    data.update(overrides)
    return F.Finding(**data)


def _add_scan(target_id: int | None, host: str, *, module: str = "scan") -> int:
    session = database.get_session()
    try:
        row = database.Scan(
            target_id=target_id,
            module=module,
            target=host,
            scan_type=module,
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


def _add_schedule(name: str, host: str) -> None:
    session = database.get_session()
    try:
        session.add(
            database.WorkflowSchedule(
                name=name,
                profile="unit",
                workflow_json="{}",
                target=host,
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


# -- risk model -----------------------------------------------------------------


def test_risk_score_weights_open_severities_and_criticality() -> None:
    assert SEVERITY_RISK["critical"] > SEVERITY_RISK["high"] > SEVERITY_RISK["medium"]
    assert SEVERITY_RISK["info"] == 0
    assert CRITICALITY_MULTIPLIER["critical"] == 5

    assert risk_score({}, "critical") == 0
    assert risk_score({"critical": 1}, "info") == 10
    assert risk_score({"critical": 1, "high": 2, "low": 3}, "low") == 23
    # A critical finding on a critical asset must outrank the same finding on
    # a low-criticality asset by the documented multiplier.
    assert risk_score({"critical": 1}, "critical") == 50
    assert risk_score({"critical": 1}, "medium") == 20


# -- inventory summary ----------------------------------------------------------


def test_inventory_summary_reports_coverage_and_risk(db_url) -> None:
    risky = add_target("risky.unit.local", criticality="high")
    add_target("cold.unit.local", criticality="low")
    add_target("retired.unit.local", status="retired")

    F.save_findings(
        [
            _finding("risky.unit.local", title="rce", severity="critical"),
            _finding("risky.unit.local", title="closed thing", severity="high"),
            _finding("ghost.unit.local", title="not inventoried", severity="high"),
        ]
    )
    closed = [
        f
        for f in F.load_findings(target="risky.unit.local")
        if f.title == "closed thing"
    ]
    F.apply_triage([closed[0].id], status="closed")
    _add_scan(risky["id"], "risky.unit.local")

    summary = inventory_summary()
    assert summary["targets"]["total"] == 3
    assert summary["targets"]["by_status"]["active"] == 2
    assert summary["targets"]["by_status"]["retired"] == 1
    assert summary["targets"]["by_criticality"]["high"] == 1
    assert summary["coverage"]["scanned"] == 1
    assert summary["coverage"]["never_scanned"] == 2
    assert summary["coverage"]["never_scanned_active"] == 1
    assert summary["coverage"]["percent_scanned"] == 33.3

    assert summary["findings"]["total"] == 3
    assert summary["findings"]["open"] == 2
    assert summary["findings"]["open_by_severity"]["critical"] == 1
    assert summary["findings"]["open_by_severity"]["high"] == 1
    assert summary["findings"]["targets_with_open"] == 1
    assert summary["findings"]["unknown_targets"] == 1
    assert summary["findings"]["unknown_target_hosts"] == ["ghost.unit.local"]

    top = summary["top_targets"]
    assert top[0]["host"] == "risky.unit.local"
    assert top[0]["risk_score"] == 30
    assert top[0]["critical"] == 1
    assert top[1]["host"] == "cold.unit.local"
    assert top[1]["risk_score"] == 0


def test_inventory_summary_is_empty_on_a_fresh_database(db_url) -> None:
    summary = inventory_summary()
    assert summary["targets"]["total"] == 0
    assert summary["coverage"]["percent_scanned"] == 0.0
    assert summary["findings"]["total"] == 0
    assert summary["top_targets"] == []


# -- target profile -------------------------------------------------------------


def test_target_profile_matches_only_the_exact_host(db_url) -> None:
    row = add_target("app.profile.local", criticality="medium", tags=["prod"])
    evil = add_target("app.profile.local.evil", criticality="critical")

    F.save_findings(
        [
            _finding("app.profile.local", title="exact", severity="high"),
            _finding("app.profile.local.evil", title="lookalike", severity="critical"),
        ]
    )
    exact_run = _add_scan(row["id"], "app.profile.local")
    evil_run = _add_scan(evil["id"], "app.profile.local.evil")
    _add_schedule("profile-exact", "app.profile.local")
    _add_schedule("profile-evil", "app.profile.local.evil")

    profile = target_profile(row["id"])
    assert profile is not None
    assert profile["target"]["host"] == "app.profile.local"
    assert [f["title"] for f in profile["findings"]] == ["exact"]
    assert [r["id"] for r in profile["runs"]] == [exact_run]
    assert [s["name"] for s in profile["schedules"]] == ["profile-exact"]
    # medium criticality doubles one high finding: (1 x 5) x 2.
    assert profile["risk_score"] == 10

    evil_profile = target_profile(evil["id"])
    assert evil_profile is not None
    assert [f["title"] for f in evil_profile["findings"]] == ["lookalike"]
    assert [r["id"] for r in evil_profile["runs"]] == [evil_run]

    assert target_profile(9999) is None


def test_list_runs_exact_target_does_not_prefix_match(db_url) -> None:
    row = add_target("run.profile.local")
    exact = _add_scan(row["id"], "run.profile.local")
    _add_scan(None, "run.profile.local.evil")

    prefixed = [run["id"] for run in list_runs(target="run.profile.local")]
    assert len(prefixed) == 2
    assert [run["id"] for run in list_runs(target="run.profile.local", exact_target=True)] == [
        exact
    ]


# -- CLI ------------------------------------------------------------------------


def test_cli_targets_summary_json_and_table(db_url, capsys) -> None:
    row = add_target("cli.summary.local", criticality="critical")
    F.save_findings([_finding("cli.summary.local", severity="critical")])
    _add_scan(row["id"], "cli.summary.local")

    assert main(["targets", "summary", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["targets"]["total"] == 1
    assert payload["top_targets"][0]["risk_score"] == 50
    assert payload["findings"]["open"] == 1

    assert main(["targets", "summary"]) == 0
    text = capsys.readouterr().out
    assert "Asset inventory summary" in text
    assert "cli.summary.local" in text
    assert "riskiest assets" in text.lower()


def test_cli_targets_summary_on_empty_inventory(db_url, capsys) -> None:
    assert main(["targets", "summary"]) == 0
    assert "no targets yet" in " ".join(capsys.readouterr().out.split())


# -- reports --------------------------------------------------------------------


def _report_args(**overrides: Any):
    base = dict(
        input=None,
        from_db=True,
        format="json",
        output=None,
        target=None,
        module=None,
        severity=None,
        status=None,
        tag=None,
        limit=None,
        include_triaged=False,
        title=None,
        inventory=True,
    )
    base.update(overrides)
    return type("Args", (), base)()


def test_report_inventory_section_is_opt_in(db_url, tmp_path) -> None:
    from sentinelsx.cli.commands import report_cmd

    add_target("report.inventory.local", criticality="high")
    F.save_findings([_finding("report.inventory.local", severity="high")])

    plain = tmp_path / "plain.json"
    assert report_cmd.run(
        _report_args(output=str(plain), inventory=False)
    ) == 0
    assert "inventory" not in json.loads(plain.read_text(encoding="utf-8"))

    with_inventory = tmp_path / "inventory.json"
    assert report_cmd.run(_report_args(output=str(with_inventory))) == 0
    report = json.loads(with_inventory.read_text(encoding="utf-8"))
    assert report["inventory"]["targets"]["total"] == 1
    assert report["inventory"]["top_targets"][0]["host"] == "report.inventory.local"

    html_out = tmp_path / "inventory.html"
    assert report_cmd.run(
        _report_args(output=str(html_out), format="html")
    ) == 0
    html = html_out.read_text(encoding="utf-8")
    assert "Asset Inventory &amp; Coverage" in html
    assert "report.inventory.local" in html

    pdf_out = tmp_path / "inventory.pdf"
    assert report_cmd.run(
        _report_args(output=str(pdf_out), format="pdf")
    ) == 0
    assert pdf_out.read_bytes().startswith(b"%PDF")


def test_report_inventory_without_from_db_is_a_usage_error(tmp_path, capsys) -> None:
    from sentinelsx.cli.commands import report_cmd

    source = tmp_path / "in.json"
    source.write_text('{"target": "x", "findings": []}', encoding="utf-8")
    args = _report_args(
        input=str(source),
        from_db=False,
        output=str(tmp_path / "out.json"),
    )
    assert report_cmd.run(args) == 2
    assert "only apply to --from-db" in " ".join(capsys.readouterr().out.split())


def test_html_and_pdf_without_inventory_stay_unchanged(tmp_path) -> None:
    from sentinelsx.modules.reporting import Reporter

    data = {
        "target": "legacy.local",
        "findings": [{"title": "legacy issue", "severity": "low"}],
    }
    html_out = tmp_path / "legacy.html"
    Reporter().generate("html", data, html_out)
    html = html_out.read_text(encoding="utf-8")
    assert "legacy issue" in html
    assert "Asset Inventory" not in html

    pdf_out = tmp_path / "legacy.pdf"
    Reporter().generate("pdf", data, pdf_out)
    assert pdf_out.read_bytes().startswith(b"%PDF")


# -- web console ----------------------------------------------------------------


def test_web_target_summary_profile_and_detail_page(db_url) -> None:
    client = create_app().test_client()
    row = add_target("web.detail.local", criticality="critical", owner="alice")
    F.save_findings(
        [
            _finding("web.detail.local", title="exact finding", severity="critical"),
            _finding("web.detail.local.evil", title="lookalike", severity="low"),
        ]
    )
    exact_run = _add_scan(row["id"], "web.detail.local")
    _add_scan(None, "web.detail.local.evil")
    _add_schedule("web-detail", "web.detail.local")

    summary = client.get("/api/v1/targets/summary")
    assert summary.status_code == 200
    payload = summary.get_json()
    assert payload["summary"]["targets"]["total"] == 1
    assert payload["summary"]["top_targets"][0]["risk_score"] == 50

    profile = client.get(f"/api/v1/targets/{row['id']}/profile")
    assert profile.status_code == 200
    body = profile.get_json()
    assert body["target"]["host"] == "web.detail.local"
    assert body["risk_score"] == 50
    assert [f["title"] for f in body["findings"]] == ["exact finding"]
    assert [r["id"] for r in body["runs"]] == [exact_run]
    assert [s["name"] for s in body["schedules"]] == ["web-detail"]

    page = client.get(f"/targets/{row['id']}")
    assert page.status_code == 200
    html = page.get_data(as_text=True)
    assert "web.detail.local" in html
    assert "exact finding" in html
    assert "lookalike" not in html

    inventory_page = client.get("/targets")
    assert inventory_page.status_code == 200
    assert f"/targets/{row['id']}" in inventory_page.get_data(as_text=True)

    assert client.get("/api/v1/targets/9999/profile").status_code == 404
    assert client.get("/targets/9999").status_code == 404
