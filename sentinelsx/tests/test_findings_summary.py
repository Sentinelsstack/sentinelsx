"""Tests for findings summaries (dashboard API + chips)."""

from __future__ import annotations

import uuid

import pytest

from sentinelsx.core import findings as F
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.web import jobs as jobs_module
from sentinelsx.web.server import create_app


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'summary.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


@pytest.fixture()
def client(db_url):
    jobs_module.reset_manager()
    return create_app().test_client()


def _target() -> str:
    return f"summary-{uuid.uuid4().hex[:8]}.local"


def _persist(
    target: str,
    *,
    title: str,
    severity: str = "high",
    module: str = "webapp",
    tags: list[str] | None = None,
) -> F.Finding:
    finding = F.Finding(
        module=module,
        category="web-vuln",
        title=title,
        severity=severity,
        target=target,
        tags=tags or [],
    )
    assert F.save_findings([finding]) == 1
    return finding


def test_summarize_counts_and_orders(db_url) -> None:
    target = _target()
    _persist(target, title="low", severity="low", tags=["xss"])
    _persist(target, title="high", severity="high", module="scan")
    dismissed = _persist(target, title="gone", severity="info")
    assert F.apply_triage([dismissed.id], status="false_positive")[0] == 1

    summary = F.summarize_findings(target=target)
    assert summary["total"] == 3
    assert summary["dismissed"] == 1
    assert summary["by_severity"] == {"info": 1, "low": 1, "high": 1}
    assert summary["by_status"] == {"new": 2, "false_positive": 1}
    assert summary["by_module"] == {"scan": 1, "webapp": 2}
    # Zero counts are omitted, not rendered as rows.
    assert "critical" not in summary["by_severity"]


def test_summarize_honours_filters(db_url) -> None:
    target = _target()
    _persist(target, title="tagged", tags=["tls"])
    _persist(target, title="untagged")
    tagged = F.summarize_findings(target=target, tag="tls")
    assert tagged["total"] == 1
    assert tagged["by_status"] == {"new": 1}

    high = F.summarize_findings(target=target, severity="high")
    assert high["total"] == 2
    no_high = F.summarize_findings(target=target, severity="critical")
    assert no_high["total"] == 0
    assert no_high["by_severity"] == {}


def test_summary_api_and_page_chips(client) -> None:
    target = _target()
    _persist(target, title="crit", severity="critical")
    _persist(target, title="high one", severity="high")
    _persist(target, title="high two", severity="high")

    payload = client.get(f"/api/v1/findings/summary?target={target}").get_json()
    summary = payload["summary"]
    assert summary["total"] == 3
    assert summary["by_severity"] == {"high": 2, "critical": 1}

    page = client.get("/findings").get_data(as_text=True)
    assert "critical 1" in page
    assert "high 2" in page
    assert "severity=critical" in page
    assert "findings" in page


def test_summary_api_reports_a_query_error(client, monkeypatch) -> None:
    def _boom(**kwargs):
        raise RuntimeError("db offline")

    monkeypatch.setattr(F, "summarize_findings", _boom)
    response = client.get("/api/v1/findings/summary")
    assert response.status_code == 500
    assert "db offline" in response.get_json()["error"]
