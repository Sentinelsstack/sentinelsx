"""Unit tests for the web application testing module (no real network)."""

from __future__ import annotations

import datetime
from typing import Any

import pytest
import requests

import sentinelsx.modules.web.dir_enum as dir_enum
from sentinelsx.modules import web
from sentinelsx.modules.web import _scope, crawler, vuln_scan


class FakeResponse:
    """Minimal stand-in for requests.Response."""

    def __init__(
        self,
        text="",
        status_code=200,
        headers=None,
        url="http://t.local/",
        elapsed=0.05,
    ):
        self.text = text
        self.status_code = status_code
        self.headers = headers or {}
        self.url = url
        self.cookies = requests.cookies.RequestsCookieJar()
        self.history = []
        self.elapsed = datetime.timedelta(seconds=elapsed)


def _url_router(responses: dict[str, Any], default: Any = None):
    """SESSION.get stand-in dispatching on URL fragments (first match wins)."""

    def get(requested, **kw):  # noqa: ANN001, ANN202
        for fragment, response in responses.items():
            if fragment in requested:
                return response
        if default is not None:
            return default
        raise AssertionError(f"unexpected request: {requested}")

    return get


# -- scope helpers ----------------------------------------------------------


class TestScope:
    def test_validate_url_adds_scheme(self):
        assert _scope.validate_url("localhost:8080/app") == "http://localhost:8080/app"

    def test_validate_url_strips_fragment(self):
        assert _scope.validate_url("http://t.local/x#frag") == "http://t.local/x"

    def test_validate_url_rejects_file_scheme(self):
        with pytest.raises(ValueError):
            _scope.validate_url("file:///etc/passwd")

    def test_validate_url_rejects_no_host(self):
        with pytest.raises(ValueError):
            _scope.validate_url("http://")

    def test_in_scope_exact_and_subdomains(self):
        assert _scope.in_scope("http://t.local/a", "t.local")
        assert not _scope.in_scope("http://evil.com", "t.local")
        assert _scope.in_scope("http://sub.t.local", "t.local", allow_subdomains=True)
        assert not _scope.in_scope("http://notsub.t.local.evil.com", "t.local")

    def test_in_scope_ignores_malformed(self):
        assert not _scope.in_scope("javascript:alert(1)", "t.local")


# -- crawler ----------------------------------------------------------------


class TestCrawler:
    def test_crawl_follows_in_scope_links(self, monkeypatch):
        pages = {
            "http://t.local/": '<a href="/page1">p1</a><a href="http://evil.com/x">bad</a>'
            '<a href="/logout">out</a>',
            "http://t.local/page1": "<a href='/page2'>p2</a>",
            "http://t.local/logout": '<a href="/page1">back</a>',
            "http://t.local/page2": "done",
        }

        def fake_get(url, **kwargs):
            response = FakeResponse(text=pages[url], url=url)
            response.headers = {"Content-Type": "text/html"}
            return response

        monkeypatch.setattr(crawler.SESSION, "get", fake_get)
        result = crawler.crawl("http://t.local/", max_pages=10)
        # BFS order: base, then its links; /logout is in-scope and followed;
        # the evil.com link must never be fetched.
        assert result.pages[0] == "http://t.local/"
        assert set(result.pages) == set(pages)
        assert not any("evil.com" in p for p in result.pages)
        assert result.errors == []

    def test_crawl_extracts_forms(self, monkeypatch):
        html = (
            '<form action="/login" method="post">'
            '<input name="user" type="text"><input name="pass" type="password">'
            '<input type="submit"></form>'
        )
        response = FakeResponse(text=html)
        response.headers = {"Content-Type": "text/html"}

        monkeypatch.setattr(crawler.SESSION, "get", lambda url, **kw: response)
        result = crawler.crawl("http://t.local/")
        assert len(result.forms) == 1
        form = result.forms[0]
        assert form["method"] == "post"
        assert form["action"] == "http://t.local/login"
        assert [f["name"] for f in form["fields"] if f["name"]] == ["user", "pass"]

    def test_crawl_records_errors_without_aborting(self, monkeypatch):
        def fake_get(url, **kwargs):
            if url.endswith("/broken"):
                raise requests.ConnectionError("boom")
            response = FakeResponse(text="<html></html>", url=url)
            response.headers = {"Content-Type": "text/html"}
            return response

        monkeypatch.setattr(crawler.SESSION, "get", fake_get)
        result = crawler.crawl("http://t.local/broken", max_pages=3)
        assert result.pages == []
        assert len(result.errors) == 1


# -- vulnerability probes -----------------------------------------------------


class TestProbes:
    def test_probe_xss_detects_raw_reflection(self, monkeypatch):
        url = "http://t.local/search?q=x"
        probe_url = vuln_scan._with_param(url, "q", f"1{vuln_scan.XSS_PAYLOAD}2")

        def fake_get(requested, **kwargs):
            reflected = FakeResponse(text=f"results for {requested}")
            return reflected

        calls = []

        def tracking_get(requested, **kwargs):
            from urllib.parse import unquote_plus

            calls.append(requested)
            decoded = unquote_plus(requested)
            body = (
                f"echo: {vuln_scan.XSS_PAYLOAD}"
                if vuln_scan.XSS_PAYLOAD in decoded
                else "no"
            )
            return FakeResponse(text=body)

        monkeypatch.setattr(vuln_scan.SESSION, "get", tracking_get)
        findings = vuln_scan.probe_xss(url, "q")
        assert calls[0] == probe_url
        assert len(findings) == 1
        assert findings[0]["type"] == "reflected_xss"
        assert findings[0]["confidence"] == "confirmed"

    def test_probe_xss_ignores_escaped_reflection(self, monkeypatch):
        escaped = f"1&lt;svg onload=alert({vuln_scan.XSS_MARKER})&gt;2"
        monkeypatch.setattr(
            vuln_scan.SESSION, "get", lambda requested, **kw: FakeResponse(text=escaped)
        )
        assert vuln_scan.probe_xss("http://t.local/?q=x", "q") == []

    def test_probe_sqli_matches_signatures(self, monkeypatch):
        error_page = FakeResponse(text="You have an error in your SQL syntax near ''")
        monkeypatch.setattr(
            vuln_scan.SESSION, "get", lambda requested, **kw: error_page
        )
        findings = vuln_scan.probe_sqli("http://t.local/item?id=3", "id")
        assert findings and findings[0]["type"] == "sqli_error_based"
        assert findings[0]["severity"] == "critical"

    def test_probe_sqli_boolean_confirmed(self, monkeypatch):
        """1=1 ~baseline while 1=2 differs -> confirmed boolean differential."""
        baseline = "x" * 2000
        router = _url_router(
            {
                "1%3D1": FakeResponse(text=baseline),  # ~baseline
                "1%3D2": FakeResponse(text="y" * 4000),  # +2000 bytes
            },
            default=FakeResponse(text=baseline),
        )
        monkeypatch.setattr(vuln_scan.SESSION, "get", router)
        findings = vuln_scan.probe_sqli(
            "http://t.local/item?id=3",
            "id",
            baseline_len=2000,
            original_value="3",
        )
        assert len(findings) == 1
        assert findings[0]["type"] == "sqli_boolean_based"
        assert findings[0]["confidence"] == "possible"
        assert findings[0]["severity"] == "high"
        assert "1=1" in findings[0]["evidence"] and "1=2" in findings[0]["evidence"]

    def test_probe_sqli_boolean_rejects_dynamic_pages(self, monkeypatch):
        """Both pair members differ -> natural page variance, not SQLi."""
        baseline = "x" * 2000
        router = _url_router(
            {
                "1%3D1": FakeResponse(text=baseline + "AAAA"),
                "1%3D2": FakeResponse(text=baseline + "BBBB"),
            },
            default=FakeResponse(text=baseline + "CCCC"),
        )
        monkeypatch.setattr(vuln_scan.SESSION, "get", router)
        findings = vuln_scan.probe_sqli(
            "http://t.local/item?id=3", "id", baseline_len=2000, original_value="3"
        )
        assert findings == []

    def test_probe_sqli_skips_timing_on_slow_baseline(self, monkeypatch):
        """A slow baseline page forbids the time-based technique."""
        calls: list[str] = []

        def get(requested, **kw):  # noqa: ANN001, ANN202
            calls.append(requested)
            return FakeResponse(text="ordinary page", elapsed=3.0)

        monkeypatch.setattr(vuln_scan.SESSION, "get", get)
        findings = vuln_scan.probe_sqli(
            "http://t.local/item?id=3",
            "id",
            baseline_len=10,
            baseline_elapsed=3.0,
            original_value="3",
        )
        assert findings == []
        assert all("SLEEP" not in c for c in calls)

    def test_probe_sqli_time_based_confirmed(self, monkeypatch):
        """A repeating >=5s delay on SLEEP raises a confirmed time-based finding."""
        calls: list[str] = []

        def get(requested, **kw):  # noqa: ANN001, ANN202
            calls.append(requested)
            delay = 5.6 if "SLEEP" in requested else 0.1
            return FakeResponse(text="rows", elapsed=delay)

        monkeypatch.setattr(vuln_scan.SESSION, "get", get)
        findings = vuln_scan.probe_sqli(
            "http://t.local/item?id=3",
            "id",
            baseline_len=10,
            baseline_elapsed=0.1,
            original_value="3",
        )
        assert len(findings) == 1
        assert findings[0]["type"] == "sqli_time_based"
        assert findings[0]["confidence"] == "confirmed"
        assert findings[0]["severity"] == "critical"
        assert "MySQL" in findings[0]["evidence"]
        # the second repeat is the confirmation run
        assert calls.count([c for c in calls if "SLEEP" in c][0]) == 2

    def test_probe_sqli_time_needs_two_delayed_answers(self, monkeypatch):
        """One delayed answer + one fast answer = inconclusive, no finding."""
        seq = [
            FakeResponse(text="rows", elapsed=5.6),  # MySQL string context sleeps
            FakeResponse(text="rows", elapsed=0.2),  # repeat fast -> inconclusive
        ]

        def get(requested, **kw):  # noqa: ANN001, ANN202
            return seq.pop(0) if seq else FakeResponse(text="rows", elapsed=0.2)

        monkeypatch.setattr(vuln_scan.SESSION, "get", get)
        findings = vuln_scan.probe_sqli(
            "http://t.local/item?id=3",
            "id",
            baseline_len=10,
            baseline_elapsed=0.1,
            original_value="3",
        )
        assert findings == []

    def test_probe_sqli_error_beats_timing(self, monkeypatch):
        """A DBMS error signature returns immediately; timing probes never run."""

        def get(requested, **kw):  # noqa: ANN001, ANN202
            assert "SLEEP" not in requested
            return FakeResponse(text="unclosed quotation mark")

        monkeypatch.setattr(vuln_scan.SESSION, "get", get)
        findings = vuln_scan.probe_sqli(
            "http://t.local/item?id=3",
            "id",
            baseline_len=10,
            baseline_elapsed=0.1,
            original_value="3",
        )
        assert findings and findings[0]["type"] == "sqli_error_based"

    def test_probe_lfi_detects_passwd(self, monkeypatch):
        page = FakeResponse(text="daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin")
        monkeypatch.setattr(vuln_scan.SESSION, "get", lambda requested, **kw: page)
        findings = vuln_scan.probe_lfi("http://t.local/file?name=", "name")
        assert findings and findings[0]["type"] == "lfi"

    def test_probe_open_redirect_location_header(self, monkeypatch):
        response = FakeResponse(status_code=302)
        response.headers = {"Location": vuln_scan.REDIRECT_PAYLOAD}
        monkeypatch.setattr(
            vuln_scan.SESSION,
            "get",
            lambda requested, **kw: response,
        )
        findings = vuln_scan.probe_open_redirect("http://t.local/?next=/home", "next")
        assert findings and findings[0]["type"] == "open_redirect"

    def test_security_headers_findings(self):
        response = FakeResponse()
        response.headers = {"X-Frame-Options": "DENY"}
        response.cookies.set_cookie(
            requests.cookies.create_cookie(name="sid", value="1", domain="t.local")
        )
        findings = vuln_scan.probe_security_headers(response)
        types = {f["type"] for f in findings}
        assert "missing_security_header" in types
        assert "insecure_cookie" in types
        # The headers actually present must not be reported as missing.
        assert not any("X-Frame-Options" in f["evidence"] for f in findings)


class TestSqlInjectionUpgrades:
    """Boolean confirmation, time-based blind and form-level SQLi probing."""

    FORM = {
        "action": "http://t.local/login",
        "method": "post",
        "fields": [{"name": "user"}, {"name": "pass"}],
    }

    def test_probe_sqli_form_error_based(self, monkeypatch):
        error_page = FakeResponse(text="pg_query(): syntax error near ''")

        def post(url, data=None, **kw):  # noqa: ANN001, ANN202
            payload = (data or {}).get("user", "")
            if "'" in payload or "OR" in payload:
                return error_page
            return FakeResponse(text="welcome")

        monkeypatch.setattr(vuln_scan.SESSION, "post", post)
        findings = vuln_scan.probe_sqli_form(self.FORM)
        assert findings and findings[0]["type"] == "sqli_error_based"
        assert findings[0]["param"] == "user"
        assert findings[0]["confidence"] == "confirmed"

    def test_scan_form_reports_xss_and_sqli(self, monkeypatch):
        """scan_form keeps the XSS check and adds the SQLi probes."""

        def fake(url, data=None, params=None, **kw):  # noqa: ANN001, ANN202
            blob = str(data or params or "")
            if vuln_scan.XSS_MARKER in blob and "<svg" in blob:
                return FakeResponse(text=blob)
            if "'" in blob:
                return FakeResponse(text="warning: mysql_fetch_array(): error")
            return FakeResponse(text="ok")

        monkeypatch.setattr(vuln_scan.SESSION, "post", fake)
        monkeypatch.setattr(vuln_scan.SESSION, "get", fake)
        findings = vuln_scan.scan_form(self.FORM)
        types = {f["type"] for f in findings}
        assert "reflected_xss_form" in types
        assert "sqli_error_based" in types

    def test_probe_sqli_form_clean_app_no_findings(self, monkeypatch):
        """A non-injectable form must produce no SQLi findings at all."""

        def post(url, data=None, **kw):  # noqa: ANN001, ANN202
            return FakeResponse(text="static login page", elapsed=0.05)

        monkeypatch.setattr(vuln_scan.SESSION, "post", post)
        assert vuln_scan.probe_sqli_form(self.FORM) == []

    def test_finding_map_knows_time_based(self):
        from sentinelsx.core.finding_map import _WEB_TITLES

        assert _WEB_TITLES["sqli_time_based"] == "Time-based blind SQL injection"


class TestWafAndScanUrl:
    def test_detect_waf_cloudflare(self, monkeypatch):
        blocked = FakeResponse(status_code=403)
        blocked.headers = {"cf-ray": "abc"}
        blocked.text = "Attention Required! | Cloudflare"
        baseline = FakeResponse(text="hello")
        responses = [baseline, blocked]

        monkeypatch.setattr(
            vuln_scan.SESSION, "get", lambda requested, **kw: responses.pop(0)
        )
        result = vuln_scan.detect_waf("http://t.local/")
        assert result["detected"] is True
        assert result["waf"] == "Cloudflare"

    def test_detect_waf_none(self, monkeypatch):
        page = FakeResponse(text="normal page")
        monkeypatch.setattr(vuln_scan.SESSION, "get", lambda requested, **kw: page)
        result = vuln_scan.detect_waf("http://t.local/")
        assert result["detected"] is False

    def test_detect_waf_generic_js_challenge(self, monkeypatch):
        """Vendor-agnostic challenge pages are reported as a soft detection."""
        page = FakeResponse(
            text="<title>One moment, please...</title><body>wait</body>"
        )
        page.headers = {"Server": "openresty"}
        monkeypatch.setattr(vuln_scan.SESSION, "get", lambda requested, **kw: page)
        result = vuln_scan.detect_waf("http://t.local/")
        assert result["detected"] is True
        assert result["waf"] == "Generic anti-bot challenge"
        assert "automated scanning may be limited" in result["evidence"][0]

    def test_scan_url_reports_findings(self, monkeypatch):
        def fake_get(requested, **kw):
            return FakeResponse(text="You have an error in your SQL syntax")

        monkeypatch.setattr(vuln_scan.SESSION, "get", fake_get)
        result = vuln_scan.scan_url("http://t.local/?q=1")
        assert result["target"] == "http://t.local/?q=1"
        assert any(f["type"].startswith("sqli") for f in result["findings"])


# -- directory enumeration -----------------------------------------------------


class TestDirEnum:
    def test_dir_enum_classifies_hits(self, monkeypatch):
        def fake_get(url, **kw):
            if "sx-baseline-" in url:
                return FakeResponse(status_code=404, text="x" * 10)
            if url == "http://t.local/admin":
                return FakeResponse(status_code=200, text="admin panel")
            if url == "http://t.local/wp-admin":
                return FakeResponse(status_code=403, text="denied")
            return FakeResponse(status_code=404, text="x" * 10)

        monkeypatch.setattr(dir_enum.SESSION, "get", fake_get)
        result = dir_enum.dir_enum("http://t.local", concurrency=5)
        assert result["checked"] >= 80
        assert {"path": "admin", "status": 200, "length": 11} in result["found"]
        assert {"path": "wp-admin", "status": 403, "length": 6} in result["forbidden"]

    def test_dir_enum_custom_wordlist(self, tmp_path, monkeypatch):
        wl = tmp_path / "words.txt"
        wl.write_text("secret\nbackup\n")
        monkeypatch.setattr(
            dir_enum.SESSION,
            "get",
            lambda url, **kw: FakeResponse(status_code=404, text="no"),
        )
        result = dir_enum.dir_enum("http://t.local", wordlist_path=wl)
        assert result["checked"] == 2

    def test_dir_enum_missing_wordlist(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            dir_enum.dir_enum("http://t.local", wordlist_path=tmp_path / "nope.txt")


# -- facade ---------------------------------------------------------------------


class TestFacade:
    def test_run_collects_errors_not_exceptions(self, monkeypatch):
        def boom(*args, **kwargs):
            raise RuntimeError("network down")

        monkeypatch.setattr(web._facade, "crawl", boom)
        monkeypatch.setattr(
            web._facade,
            "scan_url",
            lambda *a, **kw: {"target": a[0], "findings": [], "headers": []},
        )
        result = web.WebApp().run("http://t.local", crawl=True, scan=True)
        assert result["errors"]
        assert any("crawl" in e for e in result["errors"])

    def test_run_waf_only(self, monkeypatch):
        monkeypatch.setattr(
            web._facade,
            "detect_waf",
            lambda *a, **kw: {
                "target": a[0],
                "detected": False,
                "waf": None,
                "evidence": [],
            },
        )
        result = web.WebApp().run("http://t.local", waf=True, scan=False)
        assert "waf" in result
        assert "findings" not in result

    def test_run_json_serialisable(self, monkeypatch):
        monkeypatch.setattr(
            web._facade,
            "crawl",
            lambda *a, **kw: web.crawler.CrawlResult(target="http://t.local"),
        )
        monkeypatch.setattr(
            web._facade,
            "scan_url",
            lambda *a, **kw: {"target": a[0], "findings": [], "headers": []},
        )
        result = web.WebApp().run("http://t.local", scan=True)
        import json

        json.dumps(result, default=str)
