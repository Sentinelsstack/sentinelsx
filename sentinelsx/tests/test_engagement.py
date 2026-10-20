"""Tests for signed engagement files + hardened scope mode (Phase 3)."""

from __future__ import annotations

import datetime
import json

import pytest
import yaml

from sentinelsx.cli.commands import scope_cmd
from sentinelsx.core.engagement import (
    ENGAGEMENT_KEY,
    SIGNATURE_KEY,
    load_signed_scope,
    sign_engagement,
    verify_engagement,
)
from sentinelsx.core.scope import ScopeError, ScopeViolation, enforce_scope

SCOPE_YAML = """\
project: test engagement
include:
  - 10.10.0.0/24
  - "*.lab.test"
exclude:
  - 10.10.0.9
"""


@pytest.fixture()
def scope_file(tmp_path):
    path = tmp_path / "scope.yaml"
    path.write_text(SCOPE_YAML, encoding="utf-8")
    return path


def _args(**kw):
    ns = type("Args", (), {})()
    for k, v in kw.items():
        setattr(ns, k, v)
    return ns


# -- signing + verification ---------------------------------------------------------


def test_sign_and_verify_roundtrip(tmp_path, scope_file) -> None:
    out = tmp_path / "engagement.sx"
    sign_engagement(scope_file, operator="alice", days=30, out_path=out)
    assert out.exists()

    data = yaml.safe_load(out.read_text(encoding="utf-8"))
    ok, reason = verify_engagement(data)
    assert ok, reason
    assert data[ENGAGEMENT_KEY]["operator"] == "alice"
    assert data["expires"] >= datetime.date.today().isoformat()


def test_tamper_detection(tmp_path, scope_file) -> None:
    out = tmp_path / "engagement.sx"
    sign_engagement(scope_file, operator="alice", days=30, out_path=out)
    data = yaml.safe_load(out.read_text(encoding="utf-8"))

    # widen the scope -> signature must refuse
    data["include"].append("0.0.0.0/0")
    ok, reason = verify_engagement(data)
    assert not ok and "mismatch" in reason

    # extend expiry alone -> likewise refused
    data = yaml.safe_load(out.read_text(encoding="utf-8"))
    data["expires"] = "2099-01-01"
    assert verify_engagement(data)[0] is False
    assert data[SIGNATURE_KEY]  # signature present but wrong


def test_plain_scope_rejected_by_load_signed(tmp_path, scope_file) -> None:
    with pytest.raises(ScopeError, match="plain scope file"):
        load_signed_scope(scope_file)


def test_signed_scope_enforces_targets(tmp_path, scope_file) -> None:
    out = tmp_path / "engagement.sx"
    sign_engagement(scope_file, operator="alice", days=30, out_path=out)
    scope = load_signed_scope(out)
    assert scope.allows("10.10.0.4")[0] is True
    assert scope.allows("10.10.0.9")[0] is False  # excluded
    assert scope.allows("dev.lab.test")[0] is True
    assert scope.allows("8.8.8.8")[0] is False
    assert scope.project == "test engagement"


# -- hardened mode -------------------------------------------------------------------


def test_hardened_requires_scope(monkeypatch) -> None:
    monkeypatch.setenv("SENTINELSX_REQUIRE_ENGAGEMENT", "1")
    with pytest.raises(ScopeViolation, match="hardened mode"):
        enforce_scope(None, "10.10.0.4")


def test_hardened_rejects_unsigned_scope(monkeypatch, scope_file) -> None:
    monkeypatch.setenv("SENTINELSX_REQUIRE_ENGAGEMENT", "true")
    with pytest.raises(ScopeError):
        enforce_scope(str(scope_file), "10.10.0.4")


def test_hardened_accepts_signed_scope(monkeypatch, tmp_path, scope_file) -> None:
    monkeypatch.setenv("SENTINELSX_REQUIRE_ENGAGEMENT", "yes")
    out = tmp_path / "engagement.sx"
    sign_engagement(scope_file, operator="alice", days=30, out_path=out)
    enforce_scope(str(out), "10.10.0.4")  # no raise
    with pytest.raises(ScopeViolation):
        enforce_scope(str(out), "8.8.8.8")  # still scope-limited


def test_without_hardened_mode_nothing_changes(monkeypatch, scope_file) -> None:
    monkeypatch.delenv("SENTINELSX_REQUIRE_ENGAGEMENT", raising=False)
    enforce_scope(None, "8.8.8.8")  # no-op: opt-in enforcement
    enforce_scope(str(scope_file), "10.10.0.4")  # plain file still valid


# -- CLI actions ----------------------------------------------------------------------


def test_cli_sign_and_verify(capsys) -> None:
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        scope = Path(tmp) / "scope.yaml"
        scope.write_text(SCOPE_YAML, encoding="utf-8")
        out = Path(tmp) / "e.sx"

        assert (
            scope_cmd.sign_cmd(
                _args(file=str(scope), operator="alice", days=7, out=str(out))
            )
            == 0
        )
        data = yaml.safe_load(out.read_text(encoding="utf-8"))
        assert data[ENGAGEMENT_KEY]["operator"] == "alice"

        capsys.readouterr()  # discard sign_cmd's console output before the JSON read
        assert scope_cmd.verify_cmd(_args(file=str(out), json=True)) == 0
        payload = json.loads(capsys.readouterr().out)
        assert payload["signature_valid"] is True

        data["project"] = "tampered"
        tampered = Path(tmp) / "t.sx"
        tampered.write_text(yaml.safe_dump(data), encoding="utf-8")
        assert scope_cmd.verify_cmd(_args(file=str(tampered), json=True)) == 1
        payload = json.loads(capsys.readouterr().out)
        assert payload["signature_valid"] is False
