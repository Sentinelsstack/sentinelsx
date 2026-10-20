"""Tests for the engagement scope engine (core.scope + scope CLI)."""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

from sentinelsx.cli.commands import scope_cmd
from sentinelsx.core.scope import (
    Scope,
    ScopeError,
    ScopeViolation,
    enforce_scope,
)


def write_scope(tmp_path: Path, data: dict) -> str:
    path = tmp_path / "scope.yaml"
    path.write_text(yaml.safe_dump(data), encoding="utf-8")
    return str(path)


@pytest.fixture(scope="module")
def scope_file(tmp_path_factory) -> str:
    tmp = tmp_path_factory.mktemp("scopes")
    return write_scope(
        tmp,
        {
            "project": "unit-test engagement",
            "include": ["192.168.1.0/24", "scanme.example.com", "*.example.org"],
            "exclude": ["192.168.1.55", "forbidden.example.org"],
        },
    )


# -- matching rules -------------------------------------------------------------


@pytest.mark.parametrize(
    ("target", "expected"),
    [
        ("192.168.1.10", True),  # IP inside included CIDR
        ("192.168.1.55", False),  # ...but excluded takes precedence
        ("192.168.2.1", False),  # outside the /24
        ("scanme.example.com", True),  # exact host
        ("other.example.com", False),  # bare include does not match siblings
        ("host.example.org", True),  # wildcard subdomain
        ("example.org", True),  # wildcard also covers the apex
        ("example.net", False),
        ("http://scanme.example.com:8080/x", True),  # URL reduces to host
        ("scanme.example.com:8080", True),  # host:port
        ("10.0.0.99", False),  # not in scope
    ],
)
def test_allows(scope_file, target, expected) -> None:
    scope = Scope.load(scope_file)
    allowed, reason = scope.allows(target)
    assert allowed is expected
    assert reason  # always a human explanation either way


def test_discover_cidr_target(scope_file) -> None:
    scope = Scope.load(scope_file)
    allowed, _ = scope.allows("192.168.1.0/30")  # a block inside the /24
    assert allowed
    allowed, _ = scope.allows("10.0.0.0/24")
    assert not allowed


def test_allows_empty_target(scope_file) -> None:
    scope = Scope.load(scope_file)
    allowed, reason = scope.allows("")
    assert not allowed
    assert reason


# -- file semantics -------------------------------------------------------------


def test_wildcard_matched(tmp_path: Path) -> None:
    path = write_scope(tmp_path, {"include": ["*.example.com"]})
    scope = Scope.load(path)
    allowed, _ = scope.allows("https://sub.example.com/a")
    assert allowed


def test_default_expires_is_future(tmp_path: Path) -> None:
    path = write_scope(tmp_path, {"include": ["a.com"], "expires": "2099-01-01"})
    scope = Scope.load(path)
    assert scope.expires is not None


def test_expired_scope_refused(tmp_path: Path) -> None:
    path = write_scope(tmp_path, {"include": ["a.com"], "expires": "2020-01-01"})
    with pytest.raises(ScopeError, match="expired"):
        Scope.load(path)


def test_bad_expires(tmp_path: Path) -> None:
    path = write_scope(tmp_path, {"include": ["a.com"], "expires": "not-a-date"})
    with pytest.raises(ScopeError, match="invalid expires"):
        Scope.load(path)


def test_empty_include_refused(tmp_path: Path) -> None:
    path = write_scope(tmp_path, {"include": []})
    with pytest.raises(ScopeError, match="no include entries"):
        Scope.load(path)


def test_not_a_mapping(tmp_path: Path) -> None:
    path = tmp_path / "scope.yaml"
    path.write_text("- just\n- a list\n", encoding="utf-8")
    with pytest.raises(ScopeError, match="mapping"):
        Scope.load(path)


def test_missing_file() -> None:
    with pytest.raises(ScopeError, match="not readable"):
        Scope.load("does-not-exist.yaml")


def test_url_entry_normalised_to_host(tmp_path: Path) -> None:
    path = write_scope(tmp_path, {"include": ["https://web.example.net/app"]})
    scope = Scope.load(path)
    allowed, _ = scope.allows("web.example.net")
    assert allowed


# -- enforcement plumbing --------------------------------------------------------


def test_enforce_scope_noop_without_file() -> None:
    enforce_scope(None, "anything.example.com")  # must not raise


def test_enforce_scope_violation(scope_file) -> None:
    with pytest.raises(ScopeViolation):
        enforce_scope(scope_file, "10.9.9.9")


def test_enforce_scope_allows(scope_file) -> None:
    enforce_scope(scope_file, "192.168.1.20")  # must not raise

    scope = Scope.load(scope_file)
    assert scope.project == "unit-test engagement"


def test_allow_reasons() -> None:
    scope = Scope(include=["10.1.0.0/16"])
    allowed, reason = scope.allows("10.1.2.3")
    assert allowed and "10.1.0.0/16" in reason


# -- CLI wiring -------------------------------------------------------------------


def test_scope_check_cli_all(scope_file, capsys) -> None:
    args = type("Args", (), {})()
    args.target = ["192.168.1.10", "scanme.example.com"]
    args.scope = scope_file
    args.json = False
    assert scope_cmd.check_cmd(args) == 0
    assert "in scope" in capsys.readouterr().out


def test_scope_check_cli_refusal(scope_file, capsys) -> None:
    args = type("Args", (), {})()
    args.target = ["evil.example.com"]
    args.scope = scope_file
    args.json = False
    assert scope_cmd.check_cmd(args) == 2
    assert "out of scope" in capsys.readouterr().out


def test_scope_check_cli_json(scope_file, capsys) -> None:
    import json as _json

    args = type("Args", (), {})()
    args.target = ["192.168.1.10"]
    args.scope = scope_file
    args.json = True
    assert scope_cmd.check_cmd(args) == 0
    payload = _json.loads(capsys.readouterr().out)
    assert payload["results"][0]["allowed"] is True


def test_scope_check_missing_file(tmp_path: Path) -> None:
    args = type("Args", (), {})()
    args.target = ["a.com"]
    args.scope = str(tmp_path / "nope.yaml")
    args.json = False
    assert scope_cmd.check_cmd(args) == 1


def test_scope_template_stdout(capsys) -> None:
    args = type("Args", (), {})()
    args.output = None
    assert scope_cmd.template_cmd(args) == 0
    out = capsys.readouterr().out
    assert "include:" in out and "192.168.1.0/24" in out


def test_scope_template_file(tmp_path: Path, capsys) -> None:
    out = tmp_path / "starter.yaml"
    args = type("Args", (), {})()
    args.output = str(out)
    assert scope_cmd.template_cmd(args) == 0
    assert yaml.safe_load(out.read_text(encoding="utf-8"))["include"]


# -- integration with a command run ---------------------------------------------


def test_scan_run_respects_scope(monkeypatch, scope_file) -> None:
    """`scan --scope` must refuse before any scanner touches the network."""
    import argparse

    from sentinelsx.cli.commands import scan_cmd

    parser = argparse.ArgumentParser()
    scan_cmd.add_parser(parser.add_subparsers())
    args = parser.parse_args(
        ["scan", "--target", "10.0.0.1", "--ports", "80", "--scope", scope_file]
    )

    def explode(*a, **kw):  # the scanner must never be reached
        raise AssertionError("scanner ran despite out-of-scope target")

    monkeypatch.setattr(scan_cmd, "NetworkScanner", explode)
    # exit code 2 = the target is not authorised (documented contract:
    # "2 = usage error or unauthorised target")
    assert scan_cmd.run(args) == 2


def test_scope_cidr_target_must_be_fully_contained() -> None:
    """A range larger than the authorised one must be refused."""
    from sentinelsx.core.scope import Scope

    scope = Scope(include=["10.0.0.0/25"], exclude=[])
    allowed, reason = scope.allows("10.0.0.0/16")
    assert not allowed
    assert "not fully contained" in reason
    assert scope.allows("10.0.0.0/25")[0] is True


def test_scan_run_allows_in_scope(monkeypatch, scope_file) -> None:
    import argparse

    from sentinelsx.cli.commands import scan_cmd
    from sentinelsx.modules.network import parse

    parser = argparse.ArgumentParser()
    scan_cmd.add_parser(parser.add_subparsers())
    args = parser.parse_args(
        [
            "scan",
            "--target",
            "192.168.1.10",
            "--ports",
            "80",
            "--scope",
            scope_file,
            "--json",
            "--no-persist",
        ]
    )

    captured = {}

    class FakeScanner:
        def __init__(self, *a, **kw) -> None:
            pass

        def scan(self, *a, **kw):
            captured["called"] = True
            return parse(
                {
                    "target": "192.168.1.10",
                    "scan_type": "connect",
                    "ports": [{"port": 80, "state": "open", "service": "", "banner": ""}],
                }
            )

    monkeypatch.setattr(scan_cmd, "NetworkScanner", FakeScanner)
    assert scan_cmd.run(args) == 0
    assert captured["called"]
