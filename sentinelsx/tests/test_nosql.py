"""Tests for the NoSQL injection probes (operator injection, auth bypass, timing)."""

from __future__ import annotations

import datetime
import sys
from pathlib import Path
from typing import Any

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinelsx.modules.web import nosql_scan  # noqa: E402


class FakeResponse:
    """Minimal stand-in for requests.Response."""

    def __init__(
        self,
        text="",
        status_code=200,
        headers=None,
        url="http://t.local/",
        elapsed=0.05,
        cookies=None,
    ):
        self.text = text
        self.status_code = status_code
        self.headers = headers or {}
        self.url = url
        self.cookies = requests.cookies.RequestsCookieJar()
        if cookies:
            for name, value in cookies.items():
                self.cookies.set(name, value)
        self.elapsed = datetime.timedelta(seconds=elapsed)


# -- operator injection --------------------------------------------------------


def test_operator_injection_detected_by_differential(monkeypatch):
    """A much larger result set for $ne than the baseline is a possible hit."""
    baseline = FakeResponse(text="[]")

    def get(requested, **kw):  # noqa: ANN001, ANN202
        if "%24ne" in requested or "$ne" in requested:
            return FakeResponse(text="y" * 5000)
        return baseline

    monkeypatch.setattr(nosql_scan.SESSION, "get", get)
    findings = nosql_scan.probe_url(
        "http://t.local/api?user=bob", "user", baseline, baseline_elapsed=0.05
    )
    assert findings
    assert findings[0]["type"] == "nosql_operator_injection"
    assert findings[0]["confidence"] == "possible"
    assert findings[0]["severity"] == "high"


def test_mongo_error_signature_is_confirmed(monkeypatch):
    """A MongoError in the response confirms the operator was evaluated."""
    baseline = FakeResponse(text="[]")

    def get(requested, **kw):  # noqa: ANN001, ANN202
        if "%24ne" in requested or "$ne" in requested:
            return FakeResponse(text="MongoServerError: unknown operator: $ne")
        return baseline

    monkeypatch.setattr(nosql_scan.SESSION, "get", get)
    findings = nosql_scan.probe_url(
        "http://t.local/api?user=bob", "user", baseline, baseline_elapsed=0.05
    )
    assert findings
    assert findings[0]["type"] == "nosql_operator_injection"
    assert findings[0]["confidence"] == "confirmed"
    assert findings[0]["severity"] == "critical"


def test_auth_bypass_detected(monkeypatch):
    """A rejected request turned into 200 by $ne is an authentication bypass."""
    baseline = FakeResponse(text="Invalid credentials", status_code=401)

    def get(requested, **kw):  # noqa: ANN001, ANN202
        if "%24ne" in requested or "$ne" in requested:
            return FakeResponse(
                text='{"token": "abc"}',
                status_code=200,
                cookies={"sid": "s3ss10n"},
            )
        return baseline

    monkeypatch.setattr(nosql_scan.SESSION, "get", get)
    findings = nosql_scan.probe_url(
        "http://t.local/login?user=bob", "user", baseline, baseline_elapsed=0.05
    )
    assert findings
    assert findings[0]["type"] == "nosql_auth_bypass"
    assert findings[0]["severity"] == "critical"
    assert findings[0]["confidence"] == "confirmed"


def test_clean_app_yields_no_findings(monkeypatch):
    """Identical responses for every payload mean no NoSQL issue."""
    baseline = FakeResponse(text="same page")

    def get(requested, **kw):  # noqa: ANN001, ANN202
        return FakeResponse(text="same page")

    monkeypatch.setattr(nosql_scan.SESSION, "get", get)
    findings = nosql_scan.probe_url(
        "http://t.local/api?user=bob", "user", baseline, baseline_elapsed=0.05
    )
    assert findings == []


def test_400_errors_are_not_bypasses(monkeypatch):
    """A 400 answer to an operator payload is not an authentication bypass."""
    baseline = FakeResponse(text="Invalid credentials", status_code=401)

    def get(requested, **kw):  # noqa: ANN001, ANN202
        if "%24ne" in requested or "$ne" in requested:
            return FakeResponse(text="Bad Request", status_code=400)
        return baseline

    monkeypatch.setattr(nosql_scan.SESSION, "get", get)
    findings = nosql_scan.probe_url(
        "http://t.local/login?user=bob", "user", baseline, baseline_elapsed=0.05
    )
    assert not any(f["type"] == "nosql_auth_bypass" for f in findings)


# -- time-based blind ---------------------------------------------------------


def test_where_timing_confirmed(monkeypatch):
    """Two consecutive slow $where answers confirm blind NoSQL injection."""
    baseline = FakeResponse(text="[]")
    calls: list[str] = []

    def get(requested, **kw):  # noqa: ANN001, ANN202
        calls.append(requested)
        if "%24where" in requested or "$where" in requested:
            return FakeResponse(text="[]", elapsed=5.6)
        return baseline

    monkeypatch.setattr(nosql_scan.SESSION, "get", get)
    findings = nosql_scan.probe_url(
        "http://t.local/api?user=bob", "user", baseline, baseline_elapsed=0.05
    )
    assert any(f["type"] == "nosql_time_based" for f in findings)
    where_calls = [c for c in calls if "where" in c]
    assert len(where_calls) == 2  # measurement + confirmation


def test_where_timing_skipped_on_slow_baseline(monkeypatch):
    """A slow baseline disables the timing technique."""
    baseline = FakeResponse(text="[]", elapsed=3.0)
    calls: list[str] = []

    def get(requested, **kw):  # noqa: ANN001, ANN202
        calls.append(requested)
        return baseline

    monkeypatch.setattr(nosql_scan.SESSION, "get", get)
    findings = nosql_scan.probe_url(
        "http://t.local/api?user=bob", "user", baseline, baseline_elapsed=3.0
    )
    assert not any("where" in c for c in calls)
    assert findings == []


# -- forms ---------------------------------------------------------------------


def test_form_operator_injection(monkeypatch):
    """Operator names in form field names are detected."""
    form = {
        "action": "http://t.local/search",
        "method": "post",
        "fields": [{"name": "q"}],
    }
    baseline = FakeResponse(text="no results")

    def post(url, data=None, **kw):  # noqa: ANN001, ANN202
        blob = str(data or {})
        if "%24ne" in blob or "$ne" in blob:
            return FakeResponse(text="z" * 5000)
        return baseline

    monkeypatch.setattr(nosql_scan.SESSION, "post", post)
    findings = nosql_scan.probe_form(form)
    assert findings
    assert findings[0]["type"] == "nosql_operator_injection"


def test_form_clean_app_no_findings(monkeypatch):
    form = {
        "action": "http://t.local/search",
        "method": "post",
        "fields": [{"name": "q"}],
    }

    def post(url, data=None, **kw):  # noqa: ANN001, ANN202
        return FakeResponse(text="no results")

    monkeypatch.setattr(nosql_scan.SESSION, "post", post)
    assert nosql_scan.probe_form(form) == []


# -- JSON APIs ----------------------------------------------------------------


def test_harvest_fields_from_json_and_errors():
    fields = nosql_scan._harvest_fields(
        '{"users": [{"name": "bob", "email": "b@x"}]}'
    )
    assert "users" in fields
    assert "name" in fields
    assert "email" in fields

    fields = nosql_scan._harvest_fields("{'username' is required}")
    assert "username" in fields


def test_json_api_probes_harvested_field(monkeypatch):
    """JSON endpoints get operator bodies for harvested field names."""
    baseline = FakeResponse(
        text='{"error": "\'username\' is required"}',
        headers={"Content-Type": "application/json"},
    )
    bodies: list[dict[str, Any]] = []

    def post(url, json=None, **kw):  # noqa: ANN001, ANN202
        bodies.append(json or {})
        if isinstance(json, dict) and "username" in json:
            return FakeResponse(
                text='{"users": [' + "z" * 4000 + "]}",
                headers={"Content-Type": "application/json"},
            )
        return baseline

    monkeypatch.setattr(nosql_scan.SESSION, "post", post)
    findings = nosql_scan.probe_json_api("http://t.local/api/login", baseline)
    assert findings
    assert findings[0]["type"] == "nosql_operator_injection"
    assert any("username" in body for body in bodies)


def test_json_api_skips_non_json_endpoints(monkeypatch):
    baseline = FakeResponse(text="<html></html>", headers={"Content-Type": "text/html"})

    def post(*a: Any, **k: Any):
        raise AssertionError("non-JSON endpoints must not be probed")

    monkeypatch.setattr(nosql_scan.SESSION, "post", post)
    assert nosql_scan.probe_json_api("http://t.local/", baseline) == []


# -- integration with the web scanner -----------------------------------------


def test_scan_url_reports_nosql_findings(monkeypatch):
    """The web scanner surfaces NoSQL findings for query parameters."""
    from sentinelsx.modules.web import vuln_scan

    def get(requested, **kw):  # noqa: ANN001, ANN202
        if "%24ne" in requested or "$ne" in requested:
            return FakeResponse(text="q" * 5000)
        return FakeResponse(text="[]")

    monkeypatch.setattr(vuln_scan.SESSION, "get", get)
    result = vuln_scan.scan_url("http://t.local/api?user=bob")
    assert any(f["type"].startswith("nosql") for f in result["findings"])


def test_finding_map_knows_nosql_types():
    from sentinelsx.core.finding_map import _WEB_TITLES

    assert _WEB_TITLES["nosql_operator_injection"].startswith("NoSQL")
    assert _WEB_TITLES["nosql_auth_bypass"].startswith("NoSQL")
    assert _WEB_TITLES["nosql_time_based"].startswith("NoSQL")


def test_defensive_detects_nosql_operators():
    from sentinelsx.modules.defensive.threat_detection import detect_web_attacks

    findings = detect_web_attacks("GET /api?user[$ne]=x HTTP/1.1")
    assert any(f["attack"].startswith("NoSQL") for f in findings)
    # URL-encoded operator form is detected as well
    encoded = detect_web_attacks("GET /api?user%24ne=x HTTP/1.1")
    assert any(f["attack"].startswith("NoSQL") for f in encoded)
