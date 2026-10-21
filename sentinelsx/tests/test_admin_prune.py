"""Tests for ``admin prune`` (retention with a dry-run default)."""

from __future__ import annotations

import json
from datetime import datetime
from types import SimpleNamespace
from uuid import uuid4

import pytest

from sentinelsx.cli.commands import admin_cmd
from sentinelsx.core import database
from sentinelsx.core import findings as F
from sentinelsx.core.audit import get_audit_logger
from sentinelsx.core.database import dispose_engine, init_db


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'prune.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


@pytest.fixture()
def isolated_audit(tmp_path, monkeypatch):
    import sentinelsx.core.audit as audit_mod

    monkeypatch.setenv("SENTINELSX_DATA_DIR", str(tmp_path / "audit-prune"))
    audit_mod._logger = None
    yield
    audit_mod._logger = None


def _target() -> str:
    return f"prune-{uuid4().hex[:8]}.local"


def _persist(target: str, title: str) -> F.Finding:
    finding = F.Finding(
        module="webapp",
        category="web-vuln",
        title=title,
        severity="high",
        target=target,
    )
    assert F.save_findings([finding]) == 1
    return finding


def _set_seen(finding_id: str, when: datetime, *, null_last_seen: bool = False) -> None:
    with database.get_session() as session:
        values: dict[str, datetime | None] = {"discovered_at": when}
        if null_last_seen:
            values["last_seen_at"] = None
        else:
            values["last_seen_at"] = when
        session.query(database.FindingRecord).filter_by(id=finding_id).update(values)
        session.commit()


def _args(**overrides):
    values = {
        "older_than": 30,
        "target": None,
        "only_dismissed": False,
        "yes": False,
        "vacuum": False,
        "json": True,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_dry_run_counts_without_deleting(db_url, capsys) -> None:
    old = _persist(_target(), "old")
    fresh = _persist(_target(), "fresh")
    _set_seen(old.id, datetime(2020, 1, 1))

    assert admin_cmd.prune_cmd(_args()) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["dry_run"] is True
    assert report["matched"] == 1
    assert report["deleted"] == 0
    assert F.get_finding(old.id) is not None
    assert F.get_finding(fresh.id) is not None


def test_yes_deletes_old_rows_and_audits(isolated_audit, db_url, capsys) -> None:
    old = _persist(_target(), "old")
    fresh = _persist(_target(), "fresh")
    _set_seen(old.id, datetime(2020, 1, 1))

    assert admin_cmd.prune_cmd(_args(yes=True, vacuum=True)) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["deleted"] == 1
    assert report["vacuumed"] is True
    assert F.get_finding(old.id) is None
    assert F.get_finding(fresh.id) is not None
    actions = [entry["action"] for entry in get_audit_logger().read_entries()]
    assert "findings.prune" in actions


def test_null_last_seen_falls_back_to_discovered_at(db_url, capsys) -> None:
    legacy = _persist(_target(), "legacy")
    _set_seen(legacy.id, datetime(2020, 1, 1), null_last_seen=True)

    assert admin_cmd.prune_cmd(_args(yes=True)) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["deleted"] == 1
    assert F.get_finding(legacy.id) is None


def test_only_dismissed(db_url, capsys) -> None:
    target = _target()
    active = _persist(target, "active")
    dismissed = _persist(target, "dismissed")
    _set_seen(active.id, datetime(2020, 1, 1))
    _set_seen(dismissed.id, datetime(2020, 1, 1))
    assert F.apply_triage([dismissed.id], status="accepted")[0] == 1

    assert admin_cmd.prune_cmd(_args(yes=True, only_dismissed=True, target=target)) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["deleted"] == 1
    assert F.get_finding(active.id) is not None
    assert F.get_finding(dismissed.id) is None


def test_target_prefix_limits_the_scope(db_url, capsys) -> None:
    in_scope = _persist("scope-a.local", "a")
    out_scope = _persist("other-b.local", "b")
    _set_seen(in_scope.id, datetime(2020, 1, 1))
    _set_seen(out_scope.id, datetime(2020, 1, 1))

    assert admin_cmd.prune_cmd(_args(yes=True, target="scope-a")) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["matched"] == 1
    assert report["deleted"] == 1
    assert F.get_finding(in_scope.id) is None
    assert F.get_finding(out_scope.id) is not None


def test_cutoff_is_recent_enough(db_url, capsys) -> None:
    fresh = _persist(_target(), "fresh")
    assert admin_cmd.prune_cmd(_args(yes=True)) == 0
    report = json.loads(capsys.readouterr().out)
    assert report["matched"] == 0
    assert report["deleted"] == 0
    assert F.get_finding(fresh.id) is not None


def test_bad_older_than_is_a_usage_error(db_url, capsys) -> None:
    finding = _persist(_target(), "kept")
    assert admin_cmd.prune_cmd(_args(older_than=0, yes=True)) == 2
    assert "at least 1 day" in capsys.readouterr().out
    assert F.get_finding(finding.id) is not None


def test_parser_wires_prune() -> None:
    import argparse

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    admin_cmd.add_parser(subparsers)
    args = parser.parse_args(["admin", "prune", "--older-than", "7", "--yes"])
    assert args.func is admin_cmd.prune_cmd
    assert args.older_than == 7
    assert args.yes is True
