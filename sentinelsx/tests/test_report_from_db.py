"""Tests for database-backed report generation (``report --from-db``)."""

from __future__ import annotations

import json
import uuid
from typing import Any

from sentinelsx.cli.commands import report_cmd
from sentinelsx.core import findings as F
from sentinelsx.core.database import init_db


def _target() -> str:
    return f"report-{uuid.uuid4().hex[:8]}.local"


def _save(target: str, **kw: Any) -> F.Finding:
    init_db()
    data: dict[str, Any] = {
        "module": "webapp",
        "category": "web-vuln",
        "title": "report issue",
        "severity": "high",
        "target": target,
    }
    data.update(kw)
    finding = F.Finding(**data)
    assert F.save_findings([finding]) == 1
    return finding


def _args(**kw):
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
    )
    base.update(kw)
    return type("Args", (), base)()


def _report(path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_from_db_excludes_dismissed_findings(tmp_path, capsys) -> None:
    target = _target()
    keep = _save(target, title="keep me", severity="high")
    drop = _save(target, title="false alarm", severity="critical")
    F.apply_triage([drop.id], status="false_positive")

    out = tmp_path / "report.json"
    assert report_cmd.run(_args(target=target, output=str(out))) == 0
    report = _report(out)
    titles = [f["title"] for f in report["findings"]]
    assert titles == ["keep me"]
    assert report["findings"][0]["id"] == keep.id
    assert report["meta"]["excluded_triaged"] == 1
    assert report["meta"]["source"] == "findings-db"
    assert "excluded" in capsys.readouterr().out.lower()


def test_include_triaged_keeps_them(tmp_path) -> None:
    target = _target()
    _save(target, title="kept")
    drop = _save(target, title="dismissed")
    F.apply_triage([drop.id], status="accepted")

    out = tmp_path / "all.json"
    assert report_cmd.run(
        _args(target=target, output=str(out), include_triaged=True)
    ) == 0
    report = _report(out)
    assert len(report["findings"]) == 2
    assert report["meta"]["excluded_triaged"] == 0


def test_filters_by_severity_and_tag(tmp_path) -> None:
    target = _target()
    _save(target, title="low one", severity="low", tags=["infra"])
    _save(target, title="high one", severity="high", tags=["owasp"])
    other = _target()
    _save(other, title="other target", severity="high")

    out = tmp_path / "filtered.json"
    assert report_cmd.run(
        _args(target=target, output=str(out), severity="high")
    ) == 0
    report = _report(out)
    assert [f["title"] for f in report["findings"]] == ["high one"]
    assert report["meta"]["filters"]["severity"] == "high"

    assert report_cmd.run(
        _args(target=target, output=str(out), tag="infra")
    ) == 0
    assert [f["title"] for f in _report(out)["findings"]] == ["low one"]


def test_custom_title_reaches_the_report(tmp_path) -> None:
    target = _target()
    _save(target, title="one")
    out = tmp_path / "titled.json"
    assert report_cmd.run(
        _args(target=target, output=str(out), title="Client ACME - Week 12")
    ) == 0
    assert _report(out)["meta"]["title"] == "Client ACME - Week 12"


def test_html_report_from_db(tmp_path) -> None:
    target = _target()
    _save(target, title="rendered in html", severity="medium")
    out = tmp_path / "report.html"
    assert report_cmd.run(
        _args(target=target, output=str(out), format="html")
    ) == 0
    text = out.read_text(encoding="utf-8")
    assert "rendered in html" in text


def test_empty_selection_still_writes_a_report(tmp_path, capsys) -> None:
    out = tmp_path / "empty.json"
    assert report_cmd.run(_args(target="nothing-here.local", output=str(out))) == 0
    assert _report(out)["findings"] == []
    assert "no findings match" in capsys.readouterr().out


def test_filters_without_from_db_are_a_usage_error(tmp_path, capsys) -> None:
    source = tmp_path / "in.json"
    source.write_text('{"target": "x", "findings": []}', encoding="utf-8")
    args = _args(
        input=str(source),
        from_db=False,
        output=str(tmp_path / "out.json"),
        severity="high",
    )
    assert report_cmd.run(args) == 2
    assert "only apply to --from-db" in " ".join(capsys.readouterr().out.split())


def test_input_mode_is_unchanged(tmp_path) -> None:
    source = tmp_path / "in.json"
    source.write_text(
        json.dumps(
            {
                "target": "legacy.local",
                "findings": [{"title": "from file", "severity": "high"}],
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "legacy.json"
    args = _args(input=str(source), from_db=False, output=str(out))
    assert report_cmd.run(args) == 0
    report = _report(out)
    assert report["meta"]["target"] == "legacy.local"
    assert [f["title"] for f in report["findings"]] == ["from file"]
