"""Tests for the web console operations endpoints and the JSON API v1."""

from __future__ import annotations

import json

import pytest

from sentinelsx.core import findings as F
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.web import jobs as jobs_module
from sentinelsx.web.auth import AuthConfig
from sentinelsx.web.server import _db_stamp, _findings_summary, create_app

JWT_SECRET = "test-secret-at-least-32-bytes-long-abc"


@pytest.fixture()
def app():
    jobs_module.reset_manager()
    return create_app()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def auth_client():
    jobs_module.reset_manager()
    app = create_app(AuthConfig(jwt_secret=JWT_SECRET, admin_password="pw-for-tests"))
    return app.test_client()


def _persist(target: str, **kwargs) -> F.Finding:
    init_db()
    finding = F.Finding(
        module=kwargs.pop("module", "webapp"),
        category=kwargs.pop("category", "web-vuln"),
        title=kwargs.pop("title", "ops test finding"),
        severity=kwargs.pop("severity", "high"),
        target=target,
        **kwargs,
    )
    assert F.save_findings([finding]) == 1
    return finding


# -- /healthz ------------------------------------------------------------------


def test_healthz_is_ok_and_leaks_nothing(client) -> None:
    response = client.get("/healthz")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "ok"
    assert payload["database"] == "ok"
    assert payload["auth"] is False
    assert isinstance(payload["uptime_seconds"], int)
    assert isinstance(payload["jobs"]["started_total"], int)
    # no credentials, paths or environment in the probe
    text = json.dumps(payload).lower()
    for forbidden in ("password", "secret", "token", "c:\\", "/home/"):
        assert forbidden not in text


def test_healthz_job_counters_reflect_activity(client) -> None:
    app = client.application
    with app.test_request_context():
        manager = jobs_module.get_job_manager()
        job = manager.start("transform", ["transform", "aGk="])
        job.mark_finished(0)
        stats = manager.stats()
    payload = client.get("/healthz").get_json()
    assert payload["jobs"]["started_total"] >= 1
    assert payload["jobs"]["history"] >= 1
    assert stats["started_total"] >= 1


# -- /metrics ------------------------------------------------------------------


def test_metrics_exposes_prometheus_counters(client) -> None:
    response = client.get("/metrics")
    assert response.status_code == 200
    assert response.mimetype == "text/plain"
    text = response.get_data(as_text=True)
    assert "sentinelsx_up 1" in text
    assert "sentinelsx_uptime_seconds" in text
    assert "sentinelsx_jobs_started_total" in text
    assert "sentinelsx_findings_total" in text
    assert "# TYPE sentinelsx_findings gauge" in text
    assert "sentinelsx_info{" in text


def test_metrics_includes_findings_by_severity_and_status(client) -> None:
    _persist("metrics-target.local", severity="critical", status="triaged")
    text = client.get("/metrics").get_data(as_text=True)
    assert 'sentinelsx_findings{severity="critical"}' in text
    assert 'sentinelsx_findings_by_status{status="triaged"}' in text


def test_findings_summary_cache_follows_database_writes() -> None:
    """A write invalidates the cached aggregation (metrics never go stale)."""
    before = _findings_summary(ttl=60)
    _persist("cache-target.local", severity="low")
    after = _findings_summary(ttl=60)
    assert after["total"] >= before["total"] + 1
    assert after["by_severity"].get("low", 0) >= 1


def test_findings_summary_cache_follows_the_bound_database(tmp_path) -> None:
    """The aggregation cache must not survive a database switch.

    The cache is keyed on the database file that is actually in use.  Keying
    it on the default location instead would hand the counts of one database
    to the next one - the console would show the wrong severity totals.
    """

    def _seed(url: str, target: str, count: int) -> None:
        dispose_engine()
        init_db(url)
        for index in range(count):
            F.save_findings(
                [
                    F.Finding(
                        module="webapp",
                        category="web-vuln",
                        title=f"probe {index}",
                        severity="critical",
                        target=target,
                    )
                ]
            )

    first_url = f"sqlite:///{(tmp_path / 'first.db').as_posix()}"
    second_url = f"sqlite:///{(tmp_path / 'second.db').as_posix()}"

    _seed(first_url, "first.local", 1)
    first = _findings_summary(ttl=60)
    assert first["by_severity"].get("critical") == 1

    _seed(second_url, "second.local", 2)
    second = _findings_summary(ttl=60)
    assert second["by_severity"].get("critical") == 2
    assert second["total"] == 2

    # The fingerprint follows the engine, not the default location.
    stamp = _db_stamp()
    assert stamp is not None
    assert stamp[0] == str(tmp_path / "second.db")


# -- /api/v1 -------------------------------------------------------------------


def test_api_version_discovery(client) -> None:
    payload = client.get("/api/v1/version").get_json()
    assert payload["api"] == "v1"
    assert "/api/v1/findings" in payload["endpoints"]
    assert payload["health"] == "/healthz"


def test_api_findings_filters(client) -> None:
    finding = _persist(
        "api-findings.local",
        severity="medium",
        confidence="confirmed",
        tags=["api-test"],
        status="new",
    )
    response = client.get("/api/v1/findings?target=api-findings.local")
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["api"] == "v1"
    assert payload["count"] == 1
    assert payload["findings"][0]["id"] == finding.id
    assert payload["findings"][0]["title"] == "ops test finding"

    filtered = client.get(
        "/api/v1/findings?target=api-findings.local&status=closed"
    ).get_json()
    assert filtered["count"] == 0

    tagged = client.get(
        "/api/v1/findings?target=api-findings.local&tag=api-test"
    ).get_json()
    assert tagged["count"] == 1

    by_conf = client.get(
        "/api/v1/findings?target=api-findings.local&confidence=confirmed"
    ).get_json()
    assert by_conf["count"] == 1


def test_api_findings_rejects_a_bad_limit(client) -> None:
    response = client.get("/api/v1/findings?limit=ten")
    assert response.status_code == 400
    assert "limit" in response.get_json()["error"]


def test_api_findings_limit_is_capped(client) -> None:
    response = client.get("/api/v1/findings?limit=999999")
    assert response.status_code == 200  # capped, not rejected


def test_api_findings_paginates_newest_first(client) -> None:
    import uuid

    target = f"paging-{uuid.uuid4().hex[:8]}.local"
    created = [_persist(target, title=f"page {i}", severity="low") for i in range(3)]

    response = client.get(f"/api/v1/findings?target={target}&limit=2")
    first = response.get_json()
    assert response.headers["X-Total-Count"] == "3"
    assert first["total"] == 3
    assert first["count"] == 2
    assert first["offset"] == 0
    assert first["limit"] == 2

    second = client.get(
        f"/api/v1/findings?target={target}&limit=2&offset=2"
    ).get_json()
    assert second["count"] == 1
    assert second["total"] == 3

    seen = [f["id"] for f in first["findings"] + second["findings"]]
    assert sorted(seen) == sorted(f.id for f in created)  # no row skipped or repeated


def test_api_findings_total_honours_workflow_filters(client) -> None:
    import uuid

    target = f"paging-filter-{uuid.uuid4().hex[:8]}.local"
    keep = _persist(target, title="keep", severity="high", confidence="confirmed")
    drop = _persist(target, title="drop", severity="low", confidence="possible")
    F.apply_triage([drop.id], status="false_positive")

    payload = client.get(
        f"/api/v1/findings?target={target}&status=false_positive"
    ).get_json()
    assert payload["total"] == 1
    assert [f["id"] for f in payload["findings"]] == [drop.id]

    payload = client.get(
        f"/api/v1/findings?target={target}&confidence=confirmed"
    ).get_json()
    assert payload["total"] == 1
    assert [f["id"] for f in payload["findings"]] == [keep.id]


def test_api_findings_total_honours_tag_filter(client) -> None:
    import uuid

    target = f"paging-tag-{uuid.uuid4().hex[:8]}.local"
    tagged = _persist(target, title="tagged", tags=["paging"])
    _persist(target, title="untagged")

    payload = client.get(f"/api/v1/findings?target={target}&tag=paging").get_json()
    assert payload["total"] == 1
    assert payload["count"] == 1
    assert [f["id"] for f in payload["findings"]] == [tagged.id]


def test_api_findings_rejects_a_bad_offset(client) -> None:
    response = client.get("/api/v1/findings?offset=abc")
    assert response.status_code == 400
    assert "offset" in response.get_json()["error"]


def test_api_findings_negative_offset_is_clamped(client) -> None:
    payload = client.get("/api/v1/findings?offset=-5&limit=1").get_json()
    assert payload["offset"] == 0


def test_api_finding_detail_and_404(client) -> None:
    finding = _persist("api-detail.local", severity="low")
    payload = client.get(f"/api/v1/findings/{finding.id}").get_json()
    assert payload["finding"]["id"] == finding.id
    assert payload["finding"]["status"] == "new"
    missing = client.get("/api/v1/findings/does-not-exist")
    assert missing.status_code == 404


def test_api_jobs_alias(client) -> None:
    payload = client.get("/api/v1/jobs").get_json()
    assert payload["api"] == "v1"
    assert isinstance(payload["jobs"], list)
    assert "started_total" in payload["stats"]
    missing = client.get("/api/v1/jobs/nope")
    assert missing.status_code == 404


# -- job event stream ----------------------------------------------------------


def _finished_job(*lines: str):
    """Insert a finished job into the shared manager (no CLI execution)."""
    manager = jobs_module.get_job_manager()
    job = jobs_module.Job("scan", ["scan", "--target", "stream.local"])
    manager._jobs[job.id] = job  # test seam: the route reads this registry
    job.mark_started()
    for line in lines:
        job.append_output(line)
    job.mark_finished(0)
    return job


def test_job_stream_replays_output_then_ends(client) -> None:
    job = _finished_job("first line", "second line")
    response = client.get(f"/api/jobs/{job.id}/stream")
    assert response.status_code == 200
    assert response.mimetype == "text/event-stream"
    body = response.get_data(as_text=True)
    assert body.startswith("retry: 1000")
    assert body.count("event: output") == 2
    assert '"line": "first line"' in body
    assert '"line": "second line"' in body
    assert "event: status" in body
    assert '"status": "finished"' in body
    assert "event: end" in body


def test_job_stream_is_also_versioned(client) -> None:
    job = _finished_job("only line")
    response = client.get(f"/api/v1/jobs/{job.id}/stream")
    assert response.status_code == 200
    assert "event: end" in response.get_data(as_text=True)


def test_job_stream_unknown_job_is_404(client) -> None:
    response = client.get("/api/jobs/does-not-exist/stream")
    assert response.status_code == 404
    assert response.get_json()["error"] == "no such job"


# -- auth interaction ----------------------------------------------------------


def test_probes_stay_public_when_auth_is_enabled(auth_client) -> None:
    health = auth_client.get("/healthz")
    assert health.status_code == 200
    assert health.get_json()["auth"] is True
    metrics = auth_client.get("/metrics")
    assert metrics.status_code == 200


def test_findings_api_requires_authentication(auth_client) -> None:
    response = auth_client.get("/api/v1/findings")
    assert response.status_code == 401
    assert "error" in response.get_json()
    assert auth_client.get("/api/jobs/whatever/stream").status_code == 401


def test_findings_api_works_after_login(auth_client) -> None:
    """Log in with a user created for this test (the shared DB may hold another)."""
    import uuid

    from sentinelsx.core.auth import create_user

    username = f"ops-api-{uuid.uuid4().hex[:8]}"
    password = "correct-horse-battery-staple"
    create_user(username, password, role="viewer")
    login = auth_client.post(
        "/api/login", json={"username": username, "password": password}
    )
    assert login.status_code == 200
    response = auth_client.get("/api/v1/findings?limit=1")
    assert response.status_code == 200
    assert response.get_json()["api"] == "v1"
