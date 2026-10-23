"""Tests for the findings lifecycle: dedup within a run and triage gating."""

from __future__ import annotations

import uuid
from typing import Any

from sentinelsx.core import findings as F
from sentinelsx.core.database import init_db


def _target() -> str:
    return f"lifecycle-{uuid.uuid4().hex[:8]}.local"


def _make(target: str, **overrides: Any) -> F.Finding:
    data: dict[str, Any] = {
        "module": "webapp",
        "category": "web-vuln",
        "title": "missing security header",
        "severity": "low",
        "target": target,
    }
    data.update(overrides)
    return F.Finding(**data)


def _load(target: str) -> list[F.Finding]:
    return F.load_findings(target=target, limit=100)


# -- within-call dedup ---------------------------------------------------------


def test_save_findings_merges_one_issue_reported_twice() -> None:
    init_db()
    target = _target()
    first = _make(target, severity="low", tags=["a"], evidence="short")
    second = _make(
        target,
        severity="high",
        tags=["a", "b"],
        evidence="a much longer piece of evidence",
        references=["https://example.test/advisory"],
        occurrence_count=2,
    )
    assert F.save_findings([first, second]) == 1

    stored = _load(target)
    assert len(stored) == 1
    finding = stored[0]
    assert finding.severity == "high"  # worst observation wins
    assert finding.occurrence_count == 3  # 1 + 2 folded observations
    assert finding.tags == ["a", "b"]
    assert finding.references == ["https://example.test/advisory"]
    assert finding.evidence == "a much longer piece of evidence"


def test_dedup_keeps_the_latest_observation_time() -> None:
    init_db()
    target = _target()
    older = _make(target, last_seen_at="2026-01-01T00:00:00+00:00")
    newer = _make(target, last_seen_at="2026-05-05T12:00:00+00:00")
    assert F.save_findings([older, newer]) == 1
    finding = _load(target)[0]
    assert finding.last_seen_at.startswith("2026-05-05")


def test_dedup_does_not_mutate_the_caller_objects() -> None:
    init_db()
    target = _target()
    first = _make(target)
    second = _make(target, severity="critical", occurrence_count=5)
    F.save_findings([first, second])
    assert first.occurrence_count == 1
    assert first.severity == "low"
    assert second.occurrence_count == 5


def test_distinct_issues_stay_distinct_rows() -> None:
    init_db()
    target = _target()
    findings = [
        _make(target, title="missing header"),
        _make(target, title="weak cookie"),
        _make(target, title="missing header", port=8443),
    ]
    assert F.save_findings(findings) == 3
    assert len(_load(target)) == 3


def test_dedup_is_scoped_to_one_call_not_across_runs() -> None:
    """Baseline diffing needs one row per run; merging is per invocation."""
    init_db()
    target = _target()
    assert F.save_findings([_make(target)], run_id=101) == 1
    assert F.save_findings([_make(target)], run_id=102) == 1
    stored = _load(target)
    assert len(stored) == 2
    assert {f.occurrence_count for f in stored} == {1}
    runs = F.load_runs(target, module="webapp", limit=5)
    assert [run_id for run_id, _ in runs] == [101, 102]  # oldest first


def test_triaged_away_is_a_subset_of_status_vocabulary() -> None:
    assert set(F.TRIAGED_AWAY) <= set(F.STATUSES)
    assert "false_positive" in F.TRIAGED_AWAY
    assert "new" not in F.TRIAGED_AWAY


# -- triage-aware gating ------------------------------------------------------


def test_latest_status_follows_the_newest_observation() -> None:
    init_db()
    target = _target()
    F.save_findings([_make(target)], run_id=201)
    first = F.load_findings(target=target)[0]
    assert F.latest_status_by_fingerprint([first.fingerprint]) == {
        first.fingerprint: "new"
    }

    F.apply_triage([first.id], status="false_positive")
    assert F.latest_status_by_fingerprint([first.fingerprint]) == {
        first.fingerprint: "false_positive"
    }

    # re-observed by a later run: that row is newest, so it wins again
    F.save_findings([_make(target)], run_id=202)
    assert F.latest_status_by_fingerprint([first.fingerprint]) == {
        first.fingerprint: "new"
    }


def test_split_triaged_separates_decided_issues() -> None:
    init_db()
    target = _target()
    F.save_findings([_make(target, title="keep me"), _make(target, title="drop me")])
    stored = {f.title: f for f in F.load_findings(target=target)}
    F.apply_triage([stored["drop me"].id], status="false_positive")

    fresh = [_make(target, title="keep me"), _make(target, title="drop me")]
    active, suppressed = F.split_triaged(fresh)
    assert [f.title for f in active] == ["keep me"]
    assert [f.title for f in suppressed] == ["drop me"]


def test_split_triaged_precomputed_map_avoids_a_query() -> None:
    finding = _make(_target(), title="anything")
    statuses = {finding.fingerprint: "accepted"}
    active, suppressed = F.split_triaged([finding], statuses=statuses)
    assert not active and suppressed == [finding]
    # an unknown fingerprint falls back to the finding's own status
    finding.status = "closed"
    active, suppressed = F.split_triaged([finding], statuses={})
    assert not active and suppressed == [finding]


def _args(**kw):
    return type("Args", (), kw)()


def test_diff_gating_suppresses_false_positives(tmp_path, capsys) -> None:
    from sentinelsx.cli.commands import diff_cmd
    from sentinelsx.core import database
    from sentinelsx.core.database import dispose_engine, init_db

    url = f"sqlite:///{(tmp_path / 'triage.db').as_posix()}"
    init_db(url)
    target = "triage-gate.local"
    F.save_findings(
        [
            _make(target, module="scan", category="port", port=80, severity="low",
                  title="baseline"),
            _make(target, module="scan", category="port", port=22, severity="low",
                  title="baseline"),
        ],
        run_id=1,
    )
    F.save_findings(
        [
            _make(target, module="scan", category="port", port=80, severity="low",
                  title="baseline"),
            _make(target, module="scan", category="port", port=22, severity="low",
                  title="baseline"),
            _make(target, module="scan", category="port", port=443, severity="critical",
                  title="new critical"),
        ],
        run_id=2,
    )
    newest = F.load_findings(target=target, limit=10)
    added = [f for f in newest if f.title == "new critical"]
    assert len(added) == 1
    F.apply_triage([added[0].id], status="false_positive")

    args = _args(target=target, fail_on="critical", json=False, include_triaged=False)
    assert diff_cmd.run(args) == 0
    assert "suppressed" in capsys.readouterr().out

    args.include_triaged = True
    assert diff_cmd.run(args) == 2
    dispose_engine()
    database.SessionLocal = None


def test_ci_respect_triage_skips_decided_findings(tmp_path, monkeypatch, capsys) -> None:
    from sentinelsx.cli.commands import ci_cmd

    target = _target()
    F.save_findings([_make(target, severity="critical", title="known issue")])
    stored = F.load_findings(target=target)[0]
    F.apply_triage([stored.id], status="false_positive")

    payload = {"target": target, "checks": {"known issue": True}}
    path = tmp_path / "results.json"
    path.write_text(__import__("json").dumps(payload), encoding="utf-8")

    def fake_map(module, data):
        return [F.Finding.from_dict(stored.to_dict())]

    monkeypatch.setattr(ci_cmd, "results_to_findings", fake_map)
    args = _args(
        input=str(path),
        module="webapp",
        fail_on="high",
        format="table",
        output=None,
        respect_triage=False,
    )
    assert ci_cmd.run(args) == 1
    args.respect_triage = True
    assert ci_cmd.run(args) == 0
    assert "triaged away" in capsys.readouterr().out


# -- schema v5 indexes --------------------------------------------------------


def test_v5_adds_findings_query_indexes(tmp_path) -> None:
    from sqlalchemy import inspect, text

    from sentinelsx.core import database
    from sentinelsx.core.database import dispose_engine

    url = f"sqlite:///{(tmp_path / 'indexes.db').as_posix()}"
    database.init_db(url)
    engine = database._engine
    assert engine is not None
    try:
        names = {i["name"] for i in inspect(engine).get_indexes("findings")}
        assert {
            "ix_findings_target_module_status",
            "ix_findings_fingerprint_seen",
            "ix_findings_severity_status",
        } <= names
        with engine.connect() as conn:
            version = conn.execute(
                text("SELECT version FROM schema_version WHERE id = 1")
            ).scalar()
        assert version == database.SCHEMA_VERSION == 8
        # idempotent: a second init must not fail on existing indexes
        database.init_db(url)
    finally:
        dispose_engine()


# -- export -------------------------------------------------------------------


def test_export_jsonl_roundtrip(tmp_path) -> None:
    import json

    init_db()
    target = _target()
    F.save_findings(
        [_make(target, severity="high", tags=["x"], cwe=["CWE-79"])]
    )
    items = F.load_findings(target=target)
    out = tmp_path / "findings.jsonl"
    assert F.export_findings(items, out, "jsonl") == 1
    data = json.loads(out.read_text(encoding="utf-8").strip())
    assert data["target"] == target
    assert data["tags"] == ["x"]
    assert data["cwe"] == ["CWE-79"]
    assert data["fingerprint"] == items[0].fingerprint


def test_export_csv_has_a_stable_header(tmp_path) -> None:
    import csv

    init_db()
    target = _target()
    F.save_findings([_make(target, tags=["alpha", "beta"])])
    out = tmp_path / "findings.csv"
    assert F.export_findings(F.load_findings(target=target), out, "csv") == 1
    with out.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert list(rows[0]) == list(F.EXPORT_COLUMNS)
    assert rows[0]["tags"] == "alpha;beta"
    assert rows[0]["target"] == target


def test_export_rejects_unknown_format(tmp_path) -> None:
    import pytest

    with pytest.raises(ValueError):
        F.export_findings([], tmp_path / "x.xml", "xml")


def _findings_args(**kw):
    base = dict(
        summary=False,
        severity=None,
        module=None,
        target=None,
        category=None,
        status=None,
        confidence=None,
        tag=None,
        limit=50,
        json=False,
        export=None,
        format="jsonl",
        id=None,
        all=False,
        set_status=None,
        add_tag=None,
        remove_tag=None,
        assign=None,
        unassign=False,
    )
    base.update(kw)
    return _args(**base)


def test_findings_cli_exports_the_selection(tmp_path, capsys) -> None:
    from sentinelsx.cli.commands import findings_cmd

    init_db()
    target = _target()
    F.save_findings([_make(target, severity="medium", title="export me")])
    out = tmp_path / "selection.csv"
    args = _findings_args(target=target, export=str(out), format="csv")
    assert findings_cmd.run(args) == 0
    text = out.read_text(encoding="utf-8")
    assert "export me" in text
    assert text.splitlines()[0].startswith("id,module,category")
    assert "exported 1 finding(s)" in capsys.readouterr().out


def test_findings_cli_export_is_not_a_triage_action(capsys) -> None:
    from sentinelsx.cli.commands import findings_cmd

    args = _findings_args(export="x.csv", set_status="triaged")
    assert findings_cmd.run(args) == 2
    assert "listing" in capsys.readouterr().out



