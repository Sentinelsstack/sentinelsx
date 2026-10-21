"""Tests for gating a report-to-report diff (``diff --old/--new --fail-on``)."""

from __future__ import annotations

import json

from sentinelsx.cli.commands import diff_cmd


def _write(tmp_path, name: str, findings: list) -> str:
    path = tmp_path / name
    path.write_text(
        json.dumps({"target": "app.local", "findings": findings}), encoding="utf-8"
    )
    return str(path)


def _args(**kw):
    base = dict(
        old=None,
        new=None,
        target=None,
        fail_on="none",
        json=False,
        include_triaged=False,
    )
    base.update(kw)
    return type("Args", (), base)()


def _pair(tmp_path, old_findings, new_findings):
    return _write(tmp_path, "old.json", old_findings), _write(
        tmp_path, "new.json", new_findings
    )


def test_new_finding_fails_the_gate(tmp_path) -> None:
    old, new = _pair(
        tmp_path,
        [{"title": "existing", "target": "app.local", "severity": "low"}],
        [
            {"title": "existing", "target": "app.local", "severity": "low"},
            {"title": "brand new", "target": "app.local", "severity": "critical"},
        ],
    )
    assert diff_cmd.run(_args(old=old, new=new, fail_on="critical")) == 2


def test_under_threshold_and_gate_off(tmp_path) -> None:
    old, new = _pair(
        tmp_path,
        [{"title": "existing", "target": "app.local", "severity": "low"}],
        [
            {"title": "existing", "target": "app.local", "severity": "low"},
            {"title": "small", "target": "app.local", "severity": "medium"},
        ],
    )
    assert diff_cmd.run(_args(old=old, new=new, fail_on="critical")) == 0
    assert diff_cmd.run(_args(old=old, new=new, fail_on="none")) == 0


def test_severity_escalation_fails_the_gate(tmp_path) -> None:
    old, new = _pair(
        tmp_path,
        [{"title": "grows", "target": "app.local", "severity": "low"}],
        [{"title": "grows", "target": "app.local", "severity": "high"}],
    )
    assert diff_cmd.run(_args(old=old, new=new, fail_on="high")) == 2
    assert diff_cmd.run(_args(old=old, new=new, fail_on="critical")) == 0


def test_json_reports_the_gate(tmp_path, capsys) -> None:
    old, new = _pair(
        tmp_path,
        [],
        [{"title": "new", "target": "app.local", "severity": "high"}],
    )
    assert diff_cmd.run(_args(old=old, new=new, fail_on="high", json=True)) == 2
    payload = json.loads(capsys.readouterr().out)
    assert payload["gate"]["breached"] is True
    assert payload["gate"]["code"] == 2
    assert payload["gate"]["added"] == 1


def test_identical_reports_pass(tmp_path) -> None:
    findings = [{"title": "same", "target": "app.local", "severity": "high"}]
    old, new = _pair(tmp_path, findings, findings)
    assert diff_cmd.run(_args(old=old, new=new, fail_on="high")) == 0


def test_report_mode_still_requires_both_files(tmp_path, capsys) -> None:
    args = _args(old=_write(tmp_path, "only.json", []), new=None, fail_on="high")
    assert diff_cmd.run(args) == 1
    assert "both --old and --new" in capsys.readouterr().out
