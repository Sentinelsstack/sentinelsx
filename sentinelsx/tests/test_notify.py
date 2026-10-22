"""Tests for Batch 9: webhook notifications and live console jobs."""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from sentinelsx.cli.commands import notify_cmd
from sentinelsx.core import findings as F
from sentinelsx.core.audit import get_audit_logger
from sentinelsx.core.database import dispose_engine, init_db
from sentinelsx.core.notify import build_payload, select_findings

CLASS_PATH = Path(__file__).resolve().parents[1] / "web" / "static" / "app.js"


@pytest.fixture()
def db_url(tmp_path):
    url = f"sqlite:///{(tmp_path / 'notify.db').as_posix()}"
    init_db(url)
    yield url
    dispose_engine()


@pytest.fixture()
def isolated_audit(tmp_path, monkeypatch):
    import sentinelsx.core.audit as audit_mod

    monkeypatch.setenv("SENTINELSX_DATA_DIR", str(tmp_path / "audit-notify"))
    audit_mod._logger = None
    yield
    audit_mod._logger = None


class _Receiver(BaseHTTPRequestHandler):
    posts: list = []
    status: int = 200

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length)
        type(self).posts.append(
            {
                "body": json.loads(raw or b"{}"),
                "content_type": self.headers.get("Content-Type", ""),
            }
        )
        self.send_response(type(self).status)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"ok": true}')

    def log_message(self, *args) -> None:  # silence test output
        return


@pytest.fixture()
def receiver():
    posts: list = []

    class Handler(_Receiver):
        pass

    Handler.posts = posts
    Handler.status = 200
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield SimpleNamespace(
            url=f"http://127.0.0.1:{server.server_port}/hook",
            posts=posts,
            handler=Handler,
        )
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _target() -> str:
    return f"notify-{uuid4().hex[:8]}.local"


def _persist(severity: str, title: str, **kwargs) -> F.Finding:
    finding = F.Finding(
        module=kwargs.pop("module", "webapp"),
        category=kwargs.pop("category", "web-vuln"),
        title=title,
        severity=severity,
        target=kwargs.pop("target", _target()),
        evidence="password=hunter2",
        raw={"token": "raw-secret"},
        **kwargs,
    )
    assert F.save_findings([finding]) == 1
    return finding


def _args(**overrides) -> SimpleNamespace:
    values = {
        "webhook": None,
        "min_severity": None,
        "status": None,
        "module": None,
        "target": None,
        "limit": 100,
        "timeout": 2.0,
        "dry_run": False,
        "json": True,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def test_notify_posts_only_actionable_findings(
    isolated_audit, db_url, receiver, capsys
) -> None:
    critical = _persist("critical", "critical issue")
    high = _persist("high", "high issue")
    _persist("medium", "medium issue")
    dismissed = _persist("critical", "dismissed issue")
    assert F.apply_triage([dismissed.id], status="accepted")[0] == 1

    assert notify_cmd.run(_args(webhook=receiver.url)) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["sent"] is True and result["count"] == 2
    assert result["webhook"].endswith("/hook")
    assert result["min_severity"] == "high"

    assert len(receiver.posts) == 1
    post = receiver.posts[0]
    assert post["content_type"].startswith("application/json")
    body = post["body"]
    assert body["event"] == "sentinelsx.findings"
    assert body["count"] == 2
    assert {item["severity"] for item in body["findings"]} == {
        "high",
        "critical",
    }
    assert {item["id"] for item in body["findings"]} == {
        critical.id,
        high.id,
    }
    for item in body["findings"]:
        assert "evidence" not in item
        assert "raw" not in item
        assert "remediation" in item

    actions = [entry["action"] for entry in get_audit_logger().read_entries()]
    assert "findings.notify" in actions


def test_notify_min_severity_limit_and_order(db_url, receiver, capsys) -> None:
    _persist("medium", "medium one")
    _persist("high", "high one")
    _persist("critical", "critical one")
    _persist("critical", "critical two")

    assert notify_cmd.run(
        _args(webhook=receiver.url, min_severity="critical", limit=1)
    ) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["count"] == 1
    assert result["min_severity"] == "critical"
    body = receiver.posts[0]["body"]
    assert body["findings"][0]["severity"] == "critical"

    # selecting from the full corpus sorts worst-first
    selected = select_findings(min_severity="high")
    assert [finding.severity for finding in selected] == [
        "critical",
        "critical",
        "high",
    ]


def test_notify_dry_run_sends_nothing(db_url, receiver, capsys) -> None:
    _persist("critical", "dry run issue")

    assert notify_cmd.run(_args(webhook=receiver.url, dry_run=True)) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["count"] == 1
    assert payload["findings"][0]["title"] == "dry run issue"
    assert receiver.posts == []


def test_notify_nothing_matching(db_url, receiver, capsys) -> None:
    _persist("low", "low only")

    assert notify_cmd.run(_args(webhook=receiver.url)) == 0
    result = json.loads(capsys.readouterr().out)
    assert result["sent"] is False
    assert result["reason"] == "no matching findings"
    assert receiver.posts == []

    assert notify_cmd.run(_args(webhook=receiver.url, json=False)) == 0
    assert "nothing to notify" in capsys.readouterr().out


def test_notify_reports_delivery_failures(db_url, receiver, capsys) -> None:
    _persist("critical", "delivery issue")
    receiver.handler.status = 500

    assert notify_cmd.run(_args(webhook=receiver.url)) == 1
    assert "HTTP 500" in capsys.readouterr().out


def test_notify_usage_errors(db_url, capsys) -> None:
    assert notify_cmd.run(_args()) == 2
    assert "no webhook configured" in capsys.readouterr().out

    assert notify_cmd.run(_args(webhook="ftp://example.test/hook")) == 2
    assert "http" in capsys.readouterr().out

    assert notify_cmd.run(_args(webhook="http://example.test", limit=0)) == 2
    assert "--limit" in capsys.readouterr().out

    assert notify_cmd.run(_args(webhook="http://example.test", timeout=0)) == 2
    assert "--timeout" in capsys.readouterr().out


def test_notify_parser_wiring() -> None:
    import argparse

    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command")
    notify_cmd.add_parser(subparsers)

    args = parser.parse_args(
        [
            "notify",
            "--webhook",
            "https://hooks.example.test/sx",
            "--min-severity",
            "critical",
            "--dry-run",
            "--json",
        ]
    )
    assert args.func is notify_cmd.run
    assert args.min_severity == "critical"
    assert args.dry_run is True


def test_build_payload_strips_evidence() -> None:
    finding = F.Finding(
        module="webapp",
        category="web-vuln",
        title="payload issue",
        severity="critical",
        target=_target(),
        evidence="password=hunter2",
        raw={"token": "raw-secret"},
    )
    payload = build_payload([finding], min_severity="critical")
    item = payload["findings"][0]
    assert item["fingerprint"] == finding.fingerprint
    assert item["id"] == finding.id
    assert "evidence" not in item and "raw" not in item


def test_console_script_is_valid_and_streams_jobs() -> None:
    source = CLASS_PATH.read_text(encoding="utf-8")
    assert "EventSource" in source
    assert "/api/jobs/${jobId}/stream" in source

    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    result = subprocess.run(
        [node, "--check", str(CLASS_PATH)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
