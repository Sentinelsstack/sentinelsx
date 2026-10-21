"""Tests for the web console operations endpoints and the JSON API v1."""

from __future__ import annotations

import json

import pytest

from sentinelsx.core import findings as F
from sentinelsx.core.database import init_db
from sentinelsx.web import jobs as jobs_module
from sentinelsx.web.auth import AuthConfig
from sentinelsx.web.server import _findings_summary, create_app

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
